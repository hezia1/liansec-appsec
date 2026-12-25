"""Group topology inference and management service."""

import logging
from datetime import datetime

from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.db.models import (
    GroupProjectEdge, Project, ProjectVulnerability,
)

logger = logging.getLogger(__name__)


class GroupTopology:
    """Topology management for group project graph (F3)."""

    def __init__(self, db: Session):
        self.db = db

    def get_topology_data(self, group_id: int, project_ids: list[int]) -> dict:
        """Build topology data: nodes (projects with stats) + edges."""
        allowed_project_ids = set(project_ids)
        nodes = []
        for pid in project_ids:
            project = self.db.query(Project).filter_by(id=pid).first()
            if not project:
                continue

            vuln_counts = {}
            for sev in ("critical", "high", "medium", "low"):
                cnt = (
                    self.db.query(func.count(ProjectVulnerability.id))
                    .filter(
                        ProjectVulnerability.project_id == pid,
                        ProjectVulnerability.status == "open",
                        func.lower(ProjectVulnerability.severity) == sev,
                    )
                    .scalar() or 0
                )
                vuln_counts[sev] = cnt

            total = sum(vuln_counts.values())
            risk = self._quick_risk(vuln_counts) if total > 0 else 0.0

            nodes.append({
                "id": project.id,
                "name": project.name,
                "type": project.project_type,
                "language": project.language,
                "risk_score": round(risk, 1),
                "vuln_counts": vuln_counts,
                "last_scan_at": None,
                "has_graph": bool(getattr(project, "graph_node_count", None)),
            })

        # Get last scan times
        from backend.db.models import ScanTask
        for node in nodes:
            last_scan = (
                self.db.query(ScanTask.completed_at)
                .filter(ScanTask.project_id == node["id"], ScanTask.status == "completed")
                .order_by(ScanTask.completed_at.desc())
                .first()
            )
            if last_scan and last_scan.completed_at:
                node["last_scan_at"] = last_scan.completed_at.isoformat()

        # Edges
        edges_raw = (
            self.db.query(GroupProjectEdge)
            .filter_by(group_id=group_id)
            .all()
        )
        edges = [
            {
                "id": e.id,
                "source": e.source_project_id,
                "target": e.target_project_id,
                "edge_type": e.edge_type,
                "label": e.label,
                "confidence": e.confidence,
                "metadata": e.metadata_json,
            }
            for e in edges_raw
            if (
                e.source_project_id in allowed_project_ids
                and e.target_project_id in allowed_project_ids
            )
        ]

        return {"nodes": nodes, "edges": edges}

    def _extract_crg_clients(self, project_ids: list[int]) -> dict[int, list[str]]:
        """Extract integration client class names from each project's CRG graph."""
        import os
        import json
        import sqlite3

        code_graph_dir = os.environ.get("CODE_GRAPH_DIR", "/app/data/code-graphs")
        project_clients: dict[int, list[str]] = {}

        for pid in project_ids:
            meta_path = os.path.join(code_graph_dir, str(pid), "metadata.json")
            if not os.path.exists(meta_path):
                continue
            try:
                with open(meta_path) as f:
                    workspace_dir = json.load(f).get("workspace_dir")
            except Exception:
                continue
            if not workspace_dir:
                continue

            db_path = os.path.join(workspace_dir, ".code-review-graph", "graph.db")
            if not os.path.exists(db_path):
                continue

            try:
                conn = sqlite3.connect(db_path)
                cur = conn.cursor()
                cur.execute(
                    "SELECT DISTINCT name FROM nodes "
                    "WHERE kind='Class' AND is_test=0 AND ("
                    "name LIKE '%Client' OR name LIKE '%RpcClient' OR "
                    "name LIKE '%FeignClient' OR name LIKE '%DubboClient' OR "
                    "name LIKE '%FacadeClient' OR name LIKE '%RestClient' OR "
                    "name LIKE '%HttpClient' OR name LIKE '%Producer'"
                    ")"
                )
                clients = [r[0] for r in cur.fetchall()]
                conn.close()
                # Filter out generic infrastructure clients (cloud, MQ, cache, etc.)
                skip_exact = {"Client", "HttpClient", "RestClient", "WebClient"}
                # Generic infra prefixes — cloud providers, MQ, cache, storage
                skip_prefixes = (
                    "Aws", "Gcp", "Azure", "Aliyun",
                    "Kafka", "Rabbit", "Redis", "Mongo", "Dynamo",
                    "S3", "Oss", "Minio",
                    "Smtp", "SendGrid", "Mailjet",
                )
                # Generic infra/non-service suffixes
                skip_suffixes = (
                    "Producer", "Consumer", "Listener",
                    "WebsocketClient", "WebSocketClient",
                )
                clients = [c for c in clients
                           if c not in skip_exact
                           and not any(c.startswith(p) for p in skip_prefixes)
                           and not any(c.endswith(s) for s in skip_suffixes)]
                if clients:
                    project_clients[pid] = clients
            except Exception as e:
                logger.warning("Failed to query CRG for project %d: %s", pid, e)

        return project_clients

    def auto_infer_edges(self, group_id: int, project_ids: list[int]) -> list[dict]:
        """Auto-infer edges from CRG code graph analysis (Channel A).

        Strategy: extract *Client class names from each project's CRG graph,
        then regex-match client names to target project names.
        Unmatched clients are collected for LLM resolution in Channel B.
        """
        import re

        if not project_ids:
            return []

        # Build project name lookup
        project_names = {}
        for pid in project_ids:
            p = self.db.query(Project).filter_by(id=pid).first()
            if p:
                project_names[pid] = p.name

        project_clients = self._extract_crg_clients(project_ids)

        def normalize(name: str) -> str:
            return re.sub(r"[-_\s]", "", name.lower())

        # Detect common prefix among project names (e.g. "mycompany-" in
        # "mycompany-user-service", "mycompany-order-service")
        common_prefix = self._detect_common_prefix(list(project_names.values()))

        # Build normalized project name -> pid map with multiple variants
        norm_to_pid: dict[str, int] = {}
        for pid, name in project_names.items():
            norm_to_pid[normalize(name)] = pid
            # Strip detected common prefix
            if common_prefix:
                clean = re.sub(
                    r"^" + re.escape(common_prefix) + r"[-_]?",
                    "", name, flags=re.IGNORECASE,
                )
                if clean and clean != name:
                    norm_to_pid[normalize(clean)] = pid
            # Split on hyphens and add individual significant words (≥3 chars)
            # Skip the common prefix word and generic suffixes
            skip_words = {"service", "server", "app", "api", "svc", "the"}
            if common_prefix:
                skip_words.add(common_prefix.lower())
            for part in name.split("-"):
                if len(part) >= 3 and part.lower() not in skip_words:
                    norm_to_pid[normalize(part)] = pid

        new_edges = []
        self._unmatched_clients: dict[int, list[str]] = {}  # For LLM Channel B

        for src_pid, clients in project_clients.items():
            for client_name in clients:
                # Strip suffixes: AssetSwapClient -> AssetSwap
                base = re.sub(
                    r"(Internal|Rest|Rpc|Feign|Dubbo|Facade|Payment|Service|Http|Channel)?"
                    r"(Client|Gateway|Producer)$",
                    "", client_name
                )
                if not base or len(base) < 3:
                    continue
                # Also strip detected common prefix from client base name
                base_clean = base
                if common_prefix:
                    cp_pattern = re.compile(
                        r"^" + re.escape(common_prefix), re.IGNORECASE
                    )
                    base_clean = cp_pattern.sub("", base)
                norm_base = normalize(base)
                norm_base_clean = normalize(base_clean) if base_clean else norm_base

                matched = False
                for norm_proj, tgt_pid in norm_to_pid.items():
                    if tgt_pid == src_pid:
                        continue
                    if (norm_base in norm_proj or norm_proj in norm_base or
                            norm_base_clean in norm_proj or norm_proj in norm_base_clean):
                        # Check if edge already exists (any direction)
                        existing = (
                            self.db.query(GroupProjectEdge)
                            .filter_by(
                                group_id=group_id,
                                source_project_id=src_pid,
                                target_project_id=tgt_pid,
                                edge_type="api_call",
                            )
                            .first()
                        )
                        if existing:
                            matched = True
                            continue

                        src_name = project_names.get(src_pid, str(src_pid))
                        tgt_name = project_names.get(tgt_pid, str(tgt_pid))
                        edge = GroupProjectEdge(
                            group_id=group_id,
                            source_project_id=src_pid,
                            target_project_id=tgt_pid,
                            edge_type="api_call",
                            label=f"{src_name} → {tgt_name} via {client_name}",
                            confidence="auto_inferred",
                            created_by="auto",
                        )
                        self.db.add(edge)
                        new_edges.append({
                            "source": src_pid, "target": tgt_pid,
                            "edge_type": "api_call", "label": edge.label,
                        })
                        matched = True
                        break

                if not matched:
                    self._unmatched_clients.setdefault(src_pid, []).append(client_name)

        # Shared vulnerable dependencies from PV table
        pvs = (
            self.db.query(
                ProjectVulnerability.project_id,
                ProjectVulnerability.package_name,
            )
            .filter(
                ProjectVulnerability.project_id.in_(project_ids),
                ProjectVulnerability.package_name.isnot(None),
                ProjectVulnerability.package_name != "",
            )
            .distinct()
            .all()
        )
        pkg_projects: dict[str, set[int]] = {}
        for row in pvs:
            pkg_projects.setdefault(row.package_name, set()).add(row.project_id)

        for pkg, pids in pkg_projects.items():
            if len(pids) < 2:
                continue
            pid_list = sorted(pids)
            for i in range(len(pid_list)):
                for j in range(i + 1, len(pid_list)):
                    src, tgt = pid_list[i], pid_list[j]
                    existing = (
                        self.db.query(GroupProjectEdge)
                        .filter_by(
                            group_id=group_id,
                            source_project_id=src,
                            target_project_id=tgt,
                            edge_type="shared_dependency",
                        )
                        .first()
                    )
                    if existing:
                        continue
                    edge = GroupProjectEdge(
                        group_id=group_id,
                        source_project_id=src,
                        target_project_id=tgt,
                        edge_type="shared_dependency",
                        label=f"Shared: {pkg}",
                        confidence="auto_inferred",
                        created_by="auto",
                    )
                    self.db.add(edge)
                    new_edges.append({
                        "source": src, "target": tgt,
                        "edge_type": "shared_dependency", "label": edge.label,
                    })

        if new_edges:
            self.db.commit()

        return new_edges

    def llm_infer_edges(self, group_id: int, project_ids: list[int]) -> list[dict]:
        """LLM-based topology inference (Channel B).

        Uses unmatched client class names from auto_infer (Channel A) as input.
        Much smaller and more targeted prompt than passing full business knowledge.
        """
        import json
        import subprocess

        if not project_ids:
            return []

        # Build project name map
        project_names = {}
        for pid in project_ids:
            p = self.db.query(Project).filter_by(id=pid).first()
            if p:
                project_names[pid] = p.name

        # Collect unmatched clients from Channel A (or extract fresh if not available)
        unmatched = getattr(self, "_unmatched_clients", None)
        if unmatched is None:
            # Extract all clients and filter to only those without existing edges
            all_clients = self._extract_crg_clients(project_ids)
            unmatched = {}
            for pid, clients in all_clients.items():
                for c in clients:
                    existing = (
                        self.db.query(GroupProjectEdge)
                        .filter(
                            GroupProjectEdge.group_id == group_id,
                            GroupProjectEdge.source_project_id == pid,
                            GroupProjectEdge.edge_type == "api_call",
                            GroupProjectEdge.label.contains(c),
                        )
                        .first()
                    )
                    if not existing:
                        unmatched.setdefault(pid, []).append(c)

        if not unmatched:
            logger.info("No unmatched clients for LLM inference")
            return []

        # Build compact prompt: project list + unmatched clients per project
        projects_summary = {pid: name for pid, name in project_names.items()}
        unmatched_summary = {
            project_names.get(pid, str(pid)): clients
            for pid, clients in unmatched.items()
            if clients
        }

        prompt = (
            "You are matching integration client classes to target microservices.\n\n"
            f"Projects in this group (id → name):\n"
            f"{json.dumps(projects_summary, indent=2)}\n\n"
            f"Unmatched client classes (project → client class names):\n"
            f"{json.dumps(unmatched_summary, indent=2)}\n\n"
            "For each client class, determine which target project it calls.\n"
            "Example: 'CustomerUserClient' in order-core likely calls 'user-service'.\n"
            "Example: 'FundingReconClient' likely calls 'recon-center'.\n\n"
            "Rules:\n"
            "- Only match clients to projects in the group above\n"
            "- Skip clients that call external services not in this group "
            "(e.g. BinanceClient, GoogleClient, SumsubClient)\n"
            "- Skip generic infra clients (Redis, Kafka, S3, etc.)\n\n"
            'Return ONLY a JSON array:\n'
            '[{"source_project": "project-name", "target_project": "project-name", '
            '"client_class": "ClassName", '
            '"edge_type": "api_call", '
            '"label": "source → target via ClassName"}]\n'
            "Return [] if no matches found."
        )

        try:
            from backend.core.config import get_claude_env, get_claude_model_args, get_setting
            max_turns = str(int(get_setting("group_topology_max_turns", "20")))
            result = subprocess.run(
                [
                    "claude",
                    "--print",
                    "--max-turns",
                    max_turns,
                    *get_claude_model_args(),
                    "-p",
                    prompt,
                ],
                capture_output=True, text=True, timeout=180,
                env=get_claude_env(),
            )
            if result.returncode != 0:
                logger.warning("LLM topology inference failed: %s", result.stderr[:200])
                return []

            # Parse JSON from response
            output = result.stdout.strip()
            start = output.find("[")
            end = output.rfind("]") + 1
            if start < 0 or end <= start:
                return []

            edges_data = json.loads(output[start:end])
        except (subprocess.TimeoutExpired, json.JSONDecodeError, Exception) as e:
            logger.warning("LLM topology inference error: %s", e)
            return []

        # Build name -> pid reverse map
        name_to_pid = {name: pid for pid, name in project_names.items()}

        new_edges = []
        for ed in edges_data:
            # Support both project_id and project_name formats
            src = ed.get("source_project_id") or name_to_pid.get(ed.get("source_project"))
            tgt = ed.get("target_project_id") or name_to_pid.get(ed.get("target_project"))
            etype = ed.get("edge_type", "api_call")
            if not src or not tgt or src == tgt:
                continue
            if src not in project_ids or tgt not in project_ids:
                continue

            existing = (
                self.db.query(GroupProjectEdge)
                .filter_by(
                    group_id=group_id, source_project_id=src,
                    target_project_id=tgt, edge_type=etype,
                )
                .first()
            )
            if existing:
                continue

            label = ed.get("label", "")
            if not label:
                label = f"{project_names.get(src,src)} → {project_names.get(tgt,tgt)} via {ed.get('client_class','')}"
            edge = GroupProjectEdge(
                group_id=group_id, source_project_id=src,
                target_project_id=tgt, edge_type=etype,
                label=label, confidence="llm_inferred",
                created_by="llm",
            )
            self.db.add(edge)
            new_edges.append({
                "source": src, "target": tgt,
                "edge_type": etype, "label": edge.label,
            })

        if new_edges:
            self.db.commit()

        return new_edges

    # -- Edge CRUD --

    def add_edge(
        self, group_id: int, source_project_id: int, target_project_id: int,
        edge_type: str, label: str | None = None,
        metadata: dict | None = None, created_by: str = "user",
    ) -> dict:
        """Manually add an edge."""
        edge = GroupProjectEdge(
            group_id=group_id, source_project_id=source_project_id,
            target_project_id=target_project_id, edge_type=edge_type,
            label=label, confidence="confirmed",
            metadata_json=metadata, created_by=created_by,
        )
        self.db.add(edge)
        self.db.commit()
        self.db.refresh(edge)
        return {
            "id": edge.id, "source": edge.source_project_id,
            "target": edge.target_project_id, "edge_type": edge.edge_type,
        }

    def update_edge(self, edge_id: int, group_id: int, **kwargs) -> dict | None:
        """Update edge properties (label, confidence, edge_type)."""
        edge = self.db.query(GroupProjectEdge).filter_by(id=edge_id, group_id=group_id).first()
        if not edge:
            return None
        for k, v in kwargs.items():
            if v is not None and hasattr(edge, k):
                setattr(edge, k, v)
        self.db.commit()
        return {
            "id": edge.id, "edge_type": edge.edge_type,
            "label": edge.label, "confidence": edge.confidence,
        }

    def delete_edge(self, edge_id: int, group_id: int) -> bool:
        """Delete an edge."""
        edge = self.db.query(GroupProjectEdge).filter_by(id=edge_id, group_id=group_id).first()
        if not edge:
            return False
        self.db.delete(edge)
        self.db.commit()
        return True

    @staticmethod
    def _detect_common_prefix(names: list[str]) -> str | None:
        """Detect common prefix among project names (e.g. 'mycompany' from
        'mycompany-user-service', 'mycompany-order-service').

        Returns the prefix word if ≥60% of projects share it, else None.
        """
        if len(names) < 3:
            return None
        # Extract first segment before hyphen/underscore
        first_segments: list[str] = []
        for name in names:
            parts = name.replace("_", "-").split("-")
            if parts:
                first_segments.append(parts[0].lower())
        if not first_segments:
            return None
        # Find most common first segment
        from collections import Counter
        counts = Counter(first_segments)
        most_common, freq = counts.most_common(1)[0]
        # Must appear in ≥60% of names and be ≥2 chars
        if freq >= len(names) * 0.6 and len(most_common) >= 2:
            return most_common
        return None

    @staticmethod
    def _quick_risk(counts: dict) -> float:
        """Compute quick risk score from severity counts."""
        total = sum(counts.values())
        if total == 0:
            return 0.0
        weighted = (
            counts.get("critical", 0) * 10
            + counts.get("high", 0) * 5
            + counts.get("medium", 0) * 2
            + counts.get("low", 0) * 0.5
        )
        return min(weighted / total, 10.0)
