"""GraphBuilder — wraps code-review-graph (CRG) v2.3.2 function-based API.

F0 Rewrite: Uses actual CRG functions from code_review_graph.tools.
CRG stores graph in <workspace_dir>/.code-review-graph/graph.db (SQLite).
We persist metadata in /app/data/code-graphs/{project_id}/metadata.json for DB sync.
"""

import json
import logging
import os
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

# CRG availability — checked once, cached
_CRG_AVAILABLE: bool | None = None


def _crg_available() -> bool:
    global _CRG_AVAILABLE
    if _CRG_AVAILABLE is None:
        try:
            import code_review_graph.tools  # noqa: F401
            _CRG_AVAILABLE = True
            logger.info("code-review-graph detected — graph features enabled")
        except ImportError:
            _CRG_AVAILABLE = False
            logger.warning("code-review-graph not installed — graph features disabled")
    return _CRG_AVAILABLE


class _GraphDBCompat:
    """Backward-compatible shim for gb.graph_db.exists() checks.

    CRG stores graph in <workspace_dir>/.code-review-graph/graph.db.
    This path is resolved from persisted metadata after build/update.
    """

    def __init__(self, path: Path):
        self._path = path

    def exists(self) -> bool:
        return self._path.exists()

    def __str__(self):
        return str(self._path)

    def __fspath__(self):
        return str(self._path)


_EMPTY_GRAPH_DB = _GraphDBCompat(Path("/nonexistent"))


class GraphBuilder:
    """Wraps code-review-graph (CRG) for project-level graph operations.

    CRG function-based API: all operations take repo_root (workspace_dir).
    Metadata dir (graph_dir) stores our own bookkeeping at GRAPH_DIR/{project_id}/.
    CRG graph lives at <workspace_dir>/.code-review-graph/graph.db.
    """

    GRAPH_DIR = Path(os.environ.get("CODE_GRAPH_DIR", "/app/data/code-graphs"))

    def __init__(self, project_id: int):
        self.project_id = project_id
        self.graph_dir = self.GRAPH_DIR / str(project_id)
        self.metadata_file = self.graph_dir / "metadata.json"
        self.business_file = self.graph_dir / "business-knowledge.json"

        # Resolve workspace_dir from previous build metadata
        metadata = self._load_metadata()
        self._workspace_dir: str | None = metadata.get("workspace_dir")
        self._refresh_graph_db()

    def _refresh_graph_db(self) -> None:
        """Update graph_db compat shim from current workspace_dir."""
        if self._workspace_dir:
            self.graph_db = _GraphDBCompat(
                Path(self._workspace_dir) / ".code-review-graph" / "graph.db"
            )
        else:
            self.graph_db = _EMPTY_GRAPH_DB

    def _crg_db_path(self) -> Path | None:
        """Return path to CRG SQLite graph database."""
        if self._workspace_dir:
            p = Path(self._workspace_dir) / ".code-review-graph" / "graph.db"
            return p if p.exists() else None
        return None

    def query_graph_data(self, max_nodes: int = 500, max_edges: int = 2000) -> dict:
        """Query nodes + edges directly from CRG SQLite database.

        Returns file-level and function-level nodes with CALLS/IMPORTS edges,
        grouped by community. Used for graph visualization.
        """
        db_path = self._crg_db_path()
        if not db_path:
            return {"nodes": [], "edges": [], "communities": [], "community_summaries": []}

        import sqlite3
        try:
            conn = sqlite3.connect(str(db_path))
            conn.row_factory = sqlite3.Row
            cur = conn.cursor()

            # Community summaries
            cur.execute("SELECT cs.name, cs.purpose, cs.key_symbols, c.size, c.dominant_language, c.id "
                        "FROM community_summaries cs JOIN communities c ON cs.community_id = c.id")
            community_summaries = []
            comm_id_map = {}
            for r in cur.fetchall():
                cid = f"c{r['id']}"
                comm_id_map[r['id']] = cid
                community_summaries.append({
                    "id": cid, "raw_id": r['id'],
                    "name": r['name'], "purpose": r['purpose'],
                    "key_symbols": json.loads(r['key_symbols']) if r['key_symbols'] else [],
                    "size": r['size'], "language": r['dominant_language'],
                })

            # Top nodes by risk/callers (files + classes + functions, skip tests)
            cur.execute(
                "SELECT n.id, n.kind, n.name, n.qualified_name, n.file_path, n.community_id, "
                "ri.risk_score, ri.caller_count, ri.test_coverage "
                "FROM nodes n LEFT JOIN risk_index ri ON n.id = ri.node_id "
                "WHERE n.kind != 'Test' "
                "ORDER BY COALESCE(ri.caller_count, 0) DESC, COALESCE(ri.risk_score, 0) DESC "
                "LIMIT ?", (max_nodes,)
            )
            nodes = []
            node_id_map = {}
            for r in cur.fetchall():
                node_id_map[r['id']] = f"n{r['id']}"
                fp = r['file_path'] or ''
                short = r['name'] or r['qualified_name'] or '?'
                nodes.append({
                    "id": f"n{r['id']}", "raw_id": r['id'],
                    "label": short, "kind": r['kind'],
                    "file_path": fp,
                    "qualified_name": r['qualified_name'] or '',
                    "community": comm_id_map.get(r['community_id'], ''),
                    "risk_score": r['risk_score'] or 0,
                    "caller_count": r['caller_count'] or 0,
                    "test_coverage": r['test_coverage'] or 0,
                })

            # Edges between our selected nodes (CALLS + IMPORTS_FROM only)
            raw_ids = list(node_id_map.keys())
            qnames = [n['qualified_name'] for n in nodes if n['qualified_name']]
            if raw_ids and qnames:
                ph = ','.join('?' * len(qnames))
                cur.execute(
                    f"SELECT e.source_qualified, e.target_qualified, e.kind "
                    f"FROM edges e "
                    f"WHERE e.kind IN ('CALLS', 'IMPORTS_FROM') "
                    f"AND e.source_qualified IN ({ph}) "
                    f"AND e.target_qualified IN ({ph}) "
                    f"LIMIT ?",
                    qnames + qnames + [max_edges]
                )
                edges = []
                qname_to_nid = {n['qualified_name']: n['id'] for n in nodes if n['qualified_name']}
                for r in cur.fetchall():
                    src_nid = qname_to_nid.get(r['source_qualified'])
                    tgt_nid = qname_to_nid.get(r['target_qualified'])
                    if src_nid and tgt_nid and src_nid != tgt_nid:
                        edges.append({
                            "source": src_nid, "target": tgt_nid,
                            "kind": r['kind'],
                        })
            else:
                edges = []

            conn.close()
            return {
                "nodes": nodes, "edges": edges,
                "communities": community_summaries,
            }
        except Exception as e:
            logger.error(f"query_graph_data failed: {e}")
            return {"nodes": [], "edges": [], "communities": [], "community_summaries": []}

    def query_call_edges(self, *, max_edges: int = 200_000) -> set[tuple[str, str]]:
        """Query CALLS edges directly from CRG SQLite without the 500-node UI cap.

        Used by SAST evidence verification so medium/large repositories do not
        suffer false 'missing call edge' gaps caused by visualization limits.
        """
        db_path = self._crg_db_path()
        if not db_path:
            return set()

        import sqlite3
        conn = None
        try:
            try:
                conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            except sqlite3.OperationalError:
                conn = sqlite3.connect(str(db_path))
            cur = conn.cursor()
            cur.execute(
                "SELECT source_qualified, target_qualified "
                "FROM edges WHERE kind = 'CALLS' LIMIT ?",
                (max(1, int(max_edges)),),
            )
            return {
                (row[0], row[1])
                for row in cur.fetchall()
                if row[0] and row[1]
            }
        except Exception as e:
            logger.error(f"query_call_edges failed: {e}")
            return set()
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def query_callee_locations(
        self,
        file_path: str,
        line_number: int,
        *,
        limit: int = 3,
    ) -> list[dict]:
        """Find 1-hop callee definitions invoked by the symbol enclosing (file_path, line_number).

        Prioritizes security-relevant helpers (auth/perm/check/guard/validate/sanitize)
        and degrades gracefully if the CRG schema lacks line-span columns.
        """
        db_path = self._crg_db_path()
        if not db_path or not file_path or type(line_number) is not int or line_number < 1:
            return []

        import sqlite3
        norm_path = str(file_path).replace("\\", "/").lstrip("./")
        conn = None
        try:
            try:
                conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            except sqlite3.OperationalError:
                conn = sqlite3.connect(str(db_path))
            conn.row_factory = sqlite3.Row
            cur = conn.cursor()

            cur.execute("PRAGMA table_info(nodes)")
            cols = {row["name"] for row in cur.fetchall()}
            start_col = "line_start" if "line_start" in cols else ("start_line" if "start_line" in cols else None)
            end_col = "line_end" if "line_end" in cols else ("end_line" if "end_line" in cols else None)
            if not start_col or not end_col or "qualified_name" not in cols or "file_path" not in cols:
                return []

            # Match exact relative path or suffix (CRG may store absolute or relative paths)
            cur.execute(
                f"SELECT qualified_name, {start_col} AS ls, {end_col} AS le "
                f"FROM nodes "
                f"WHERE (file_path = ? OR replace(file_path, '\\', '/') LIKE ?) "
                f"AND {start_col} IS NOT NULL AND {end_col} IS NOT NULL "
                f"AND {start_col} <= ? AND {end_col} >= ? "
                f"AND kind != 'File' "
                f"ORDER BY ({end_col} - {start_col}) ASC LIMIT 1",
                (norm_path, f"%/{norm_path}", line_number, line_number),
            )
            enclosing = cur.fetchone()
            if not enclosing or not enclosing["qualified_name"]:
                return []

            cur.execute(
                f"SELECT DISTINCT n.file_path, n.name, n.qualified_name, "
                f"n.{start_col} AS ls, n.{end_col} AS le "
                f"FROM edges e "
                f"JOIN nodes n ON n.qualified_name = e.target_qualified "
                f"WHERE e.kind = 'CALLS' AND e.source_qualified = ? "
                f"AND n.file_path IS NOT NULL AND n.{start_col} IS NOT NULL "
                f"AND n.kind != 'Test' LIMIT 30",
                (enclosing["qualified_name"],),
            )
            security_tokens = (
                "auth", "perm", "role", "access", "guard", "check", "verify",
                "valid", "sanit", "escape", "filter", "owner", "tenant", "allow",
                "policy", "csrf", "token", "session",
            )
            candidates = []
            repo_prefix = (str(self._workspace_dir).replace("\\", "/").rstrip("/") + "/") if self._workspace_dir else ""
            for row in cur.fetchall():
                raw_fp = str(row["file_path"]).replace("\\", "/")
                if repo_prefix and raw_fp.startswith(repo_prefix):
                    rel_fp = raw_fp[len(repo_prefix):]
                else:
                    rel_fp = raw_fp.lstrip("./")
                name_lower = f"{row['name'] or ''} {row['qualified_name'] or ''}".lower()
                priority = 0 if any(tok in name_lower for tok in security_tokens) else 1
                candidates.append((
                    priority,
                    rel_fp == norm_path,
                    {
                        "file": rel_fp,
                        "line_start": int(row["ls"]),
                        "line_end": int(row["le"]) if row["le"] is not None else int(row["ls"]),
                        "qualified_name": row["qualified_name"],
                    },
                ))
            candidates.sort(key=lambda item: (item[0], item[1], item[2]["file"], item[2]["line_start"]))
            return [item[2] for item in candidates[:max(1, int(limit))]]
        except Exception as e:
            logger.debug(f"query_callee_locations skipped: {e}")
            return []
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    # ------------------------------------------------------------------
    # Build / Update
    # ------------------------------------------------------------------

    def build(self, workspace_dir: str) -> dict:
        """Full build via CRG CLI subprocess.

        Uses subprocess instead of direct function call because CRG's full_build
        uses ProcessPoolExecutor, which fails in Celery's daemon worker processes
        ("daemonic processes are not allowed to have children").
        The CLI runs as a separate non-daemon process, avoiding this issue.
        """
        self._workspace_dir = workspace_dir
        self.graph_dir.mkdir(parents=True, exist_ok=True)

        if not _crg_available():
            return {"error": "code-review-graph not installed"}

        try:
            import subprocess
            result = subprocess.run(
                ["code-review-graph", "build", "--repo", workspace_dir],
                capture_output=True, text=True, timeout=300,
            )

            if result.returncode != 0:
                logger.error(
                    f"CRG build CLI failed (rc={result.returncode}): "
                    f"stderr={result.stderr[:500]}"
                )
                return {"error": f"CRG build failed: {result.stderr[:200]}"}

            stats = self._fetch_crg_stats(workspace_dir)
            metadata = {
                "workspace_dir": workspace_dir,
                "branch": self._get_current_branch(workspace_dir),
                "commit_sha": self._get_current_commit(workspace_dir),
                "node_count": stats.get("total_nodes", 0),
                "edge_count": stats.get("total_edges", 0),
                "last_updated": datetime.utcnow().isoformat(),
                "build_type": "full",
            }
            self._save_metadata(metadata)
            self._refresh_graph_db()
            logger.info(
                f"Graph built for project {self.project_id}: "
                f"nodes={metadata['node_count']}, edges={metadata['edge_count']}"
            )
            return stats

        except subprocess.TimeoutExpired:
            logger.error(f"CRG build timed out for project {self.project_id}")
            return {"error": "CRG build timed out (300s)"}
        except Exception as e:
            logger.error(f"Graph build failed for project {self.project_id}: {e}", exc_info=True)
            return {"error": str(e)}

    def update(self, workspace_dir: str) -> dict:
        """Incremental update via CRG CLI subprocess.

        Same daemon-process issue as build() — use CLI subprocess.
        """
        self._workspace_dir = workspace_dir

        if not self.graph_db.exists():
            return self.build(workspace_dir)

        if not _crg_available():
            return {"error": "code-review-graph not installed"}

        try:
            import subprocess
            result = subprocess.run(
                ["code-review-graph", "update", "--repo", workspace_dir],
                capture_output=True, text=True, timeout=120,
            )

            if result.returncode != 0:
                logger.error(f"CRG update CLI failed (rc={result.returncode}): {result.stderr[:500]}")
                return {"error": f"CRG update failed: {result.stderr[:200]}"}

            stats = self._fetch_crg_stats(workspace_dir)
            metadata = self._load_metadata()
            metadata.update({
                "workspace_dir": workspace_dir,
                "commit_sha": self._get_current_commit(workspace_dir),
                "node_count": stats.get("total_nodes", metadata.get("node_count", 0)),
                "edge_count": stats.get("total_edges", metadata.get("edge_count", 0)),
                "last_updated": datetime.utcnow().isoformat(),
                "build_type": "incremental",
            })
            self._save_metadata(metadata)
            self._refresh_graph_db()
            logger.info(f"Graph updated for project {self.project_id}")
            return result

        except Exception as e:
            logger.error(f"Graph update failed: {e}", exc_info=True)
            return {"error": str(e)}

    def ensure_fresh(self, workspace_dir: str, scan_mode: str) -> dict:
        """Ensure graph freshness based on scan mode."""
        if scan_mode in ("pr", "diff"):
            return self.update(workspace_dir)
        elif scan_mode == "full":
            if not self.graph_db.exists():
                return self.build(workspace_dir)
            elif self._is_stale():
                return self.update(workspace_dir)
            else:
                return self._load_metadata()
        else:
            return self._load_metadata()

    # ------------------------------------------------------------------
    # Query methods — wrap CRG function API
    # ------------------------------------------------------------------

    def _repo_root(self) -> Path | None:
        """Return workspace dir as Path for CRG functions (fixes _validate_repo_root bug)."""
        return Path(self._workspace_dir) if self._workspace_dir else None

    def query_communities(self) -> list[dict]:
        """Query code communities via CRG list_communities_func."""
        if not self._workspace_dir or not _crg_available():
            return []
        try:
            from code_review_graph.tools import list_communities_func
            result = list_communities_func(repo_root=self._repo_root())
            return result.get("communities", [])
        except Exception as e:
            logger.error(f"query_communities failed: {e}")
            return []

    def query_hub_nodes(self) -> list[dict]:
        """Query hub nodes via CRG analysis (bypassing buggy get_hub_nodes_func)."""
        if not self._workspace_dir or not _crg_available():
            return []
        try:
            from code_review_graph.tools._common import _get_store
            from code_review_graph.analysis import find_hub_nodes
            store, _ = _get_store(str(self._repo_root()))
            return find_hub_nodes(store, top_n=20)
        except Exception as e:
            logger.error(f"query_hub_nodes failed: {e}")
            return []

    def query_bridge_nodes(self) -> list[dict]:
        """Query bridge nodes via CRG analysis (bypassing buggy get_bridge_nodes_func)."""
        if not self._workspace_dir or not _crg_available():
            return []
        try:
            from code_review_graph.tools._common import _get_store
            from code_review_graph.analysis import find_bridge_nodes
            store, _ = _get_store(str(self._repo_root()))
            return find_bridge_nodes(store, top_n=20)
        except Exception as e:
            logger.error(f"query_bridge_nodes failed: {e}")
            return []

    def query_flows(self) -> list[dict]:
        """Query execution flows via CRG list_flows."""
        if not self._workspace_dir or not _crg_available():
            return []
        try:
            from code_review_graph.tools import list_flows
            result = list_flows(repo_root=self._repo_root())
            return result.get("flows", [])
        except Exception as e:
            logger.error(f"query_flows failed: {e}")
            return []

    def query_blast_radius(self, changed_files: list[str]) -> dict:
        """Query blast radius via CRG get_impact_radius."""
        if not self._workspace_dir or not _crg_available():
            return {"nodes": [], "edges": []}
        try:
            from code_review_graph.tools import get_impact_radius
            return get_impact_radius(
                changed_files=changed_files,
                repo_root=self._repo_root(),
            )
        except Exception as e:
            logger.error(f"query_blast_radius failed: {e}")
            return {"nodes": [], "edges": []}

    def query_affected_flows(self, changed_files: list[str]) -> list[dict]:
        """Query affected flows via CRG get_affected_flows_func."""
        if not self._workspace_dir or not _crg_available():
            return []
        try:
            from code_review_graph.tools import get_affected_flows_func
            result = get_affected_flows_func(
                changed_files=changed_files,
                repo_root=self._repo_root(),
            )
            return result.get("flows", result.get("affected_flows", []))
        except Exception as e:
            logger.error(f"query_affected_flows failed: {e}")
            return []

    def query_all_nodes(self) -> list[dict]:
        """Collect nodes from community members.

        CRG doesn't expose a direct "list all nodes" function.
        We extract node names from community member lists.
        """
        if not self._workspace_dir or not _crg_available():
            return []
        try:
            from code_review_graph.tools import list_communities_func
            result = list_communities_func(repo_root=self._repo_root())
            nodes = []
            for comm in result.get("communities", []):
                for member in comm.get("members", []):
                    nodes.append({
                        "name": member if isinstance(member, str) else member.get("name", "?"),
                        "type": "node",
                        "community": comm.get("name", "?"),
                    })
            return nodes
        except Exception as e:
            logger.error(f"query_all_nodes failed: {e}")
            return []

    def query_all_edges(self) -> list[dict]:
        """Return edge count from stats. CRG doesn't expose raw edge listing."""
        metadata = self._load_metadata()
        count = metadata.get("edge_count", 0)
        return [{"count": count}] if count else []

    def query_architecture_overview(self) -> dict:
        """Query architecture overview via CRG get_architecture_overview_func."""
        if not self._workspace_dir or not _crg_available():
            return {}
        try:
            from code_review_graph.tools import get_architecture_overview_func
            return get_architecture_overview_func(repo_root=self._repo_root())
        except Exception as e:
            logger.error(f"query_architecture_overview failed: {e}")
            return {}

    def query_wiki(self) -> list[dict]:
        """Query wiki pages via CRG generate_wiki_func.

        CRG writes wiki as markdown files to .code-review-graph/wiki/.
        generate_wiki_func returns {status, wiki_dir, pages_generated, ...}.
        We read the actual files from wiki_dir.
        """
        if not self._workspace_dir or not _crg_available():
            return []
        try:
            from code_review_graph.tools import generate_wiki_func
            result = generate_wiki_func(repo_root=self._repo_root())

            # First check if pages are returned inline
            pages = result.get("wiki_pages", result.get("pages", []))
            if pages:
                return pages

            # Otherwise read from wiki_dir on disk
            wiki_dir = result.get("wiki_dir")
            if wiki_dir and Path(wiki_dir).is_dir():
                pages = []
                for md_file in sorted(Path(wiki_dir).glob("*.md")):
                    title = md_file.stem.replace("-", " ").title()
                    community = title.split(" ")[0] if " " in title else title
                    pages.append({
                        "community": community,
                        "title": title,
                        "content": md_file.read_text(encoding="utf-8"),
                    })
                return pages

            return []
        except Exception as e:
            logger.error(f"query_wiki failed: {e}")
            return []

    def query_surprising_connections(self) -> list[dict]:
        """Query surprising connections (anomalous couplings, bypassing buggy wrapper)."""
        if not self._workspace_dir or not _crg_available():
            return []
        try:
            from code_review_graph.tools._common import _get_store
            from code_review_graph.analysis import find_surprising_connections
            store, _ = _get_store(str(self._repo_root()))
            return find_surprising_connections(store, top_n=15)
        except Exception as e:
            logger.error(f"query_surprising_connections failed: {e}")
            return []

    def query_knowledge_gaps(self) -> list[dict]:
        """Query knowledge gaps: isolated nodes and untested hotspots.

        Bypasses CRG's buggy get_knowledge_gaps (sqlite3.Row type issue)
        by querying the graph.db directly, same pattern as query_graph_data().
        """
        db_path = self._crg_db_path()
        if not db_path:
            return []

        import sqlite3
        try:
            conn = sqlite3.connect(str(db_path))
            conn.row_factory = sqlite3.Row
            cur = conn.cursor()

            gaps = []

            # Isolated nodes: no callers, not files
            cur.execute(
                "SELECT n.name, n.qualified_name, n.file_path, n.kind "
                "FROM nodes n LEFT JOIN risk_index ri ON n.id = ri.node_id "
                "WHERE n.kind != 'File' AND n.kind != 'Test' "
                "AND COALESCE(ri.caller_count, 0) = 0 "
                "LIMIT 20"
            )
            isolated = [
                {"name": r["name"], "file": r["file_path"], "kind": r["kind"]}
                for r in cur.fetchall()
            ]
            if isolated:
                gaps.append({
                    "type": "isolated_nodes",
                    "count": len(isolated),
                    "items": isolated,
                })

            # Untested hotspots: high callers but low test coverage
            cur.execute(
                "SELECT n.name, n.qualified_name, n.file_path, ri.caller_count "
                "FROM nodes n JOIN risk_index ri ON n.id = ri.node_id "
                "WHERE ri.caller_count > 5 "
                "AND (ri.test_coverage IS NULL OR CAST(ri.test_coverage AS REAL) < 0.1) "
                "LIMIT 20"
            )
            untested = [
                {"name": r["name"], "file": r["file_path"], "callers": r["caller_count"]}
                for r in cur.fetchall()
            ]
            if untested:
                gaps.append({
                    "type": "untested_hotspots",
                    "count": len(untested),
                    "items": untested,
                })

            conn.close()
            return gaps
        except Exception as e:
            logger.error(f"query_knowledge_gaps failed: {e}")
            return []

    # ------------------------------------------------------------------
    # Context generation for scanner prompt injection
    # ------------------------------------------------------------------

    def get_audit_context(
        self, scan_mode: str, changed_files: list[str] | None = None
    ) -> dict:
        """Aggregate three-layer prior knowledge for scanner prompt injection.

        Layer 1 (Code Graph): communities, hubs, bridges, blast_radius,
            affected_flows, surprising_connections, architecture overview
        Layer 2 (Business KG): business_domains, trust_boundaries,
            business_flows (from knowledge_sync extracted data)
        Layer 3 (PV History): prior PV annotations from graph metadata

        Returns dict with keys: layer1, layer2, layer3, summary_text
        """
        result = {"layer1": {}, "layer2": {}, "layer3": {}, "summary_text": ""}

        if not self.graph_db.exists():
            return result

        # --- Layer 1: Code Graph ---
        try:
            l1 = result["layer1"]

            # Architecture overview (communities + coupling warnings)
            arch = self.query_architecture_overview()
            if arch:
                l1["architecture"] = arch

            # Communities
            communities = self.query_communities()
            if communities:
                l1["communities"] = [
                    {
                        "name": c.get("name", "?"),
                        "size": c.get("node_count", c.get("size", 0)),
                        "purpose": c.get("purpose", ""),
                    }
                    for c in communities[:20]
                ]

            # Hub and bridge nodes
            hubs = self.query_hub_nodes()
            if hubs:
                l1["hubs"] = [
                    {"name": h.get("name", "?"), "callers": h.get("caller_count", h.get("total_degree", 0))}
                    for h in hubs[:15]
                ]

            bridges = self.query_bridge_nodes()
            if bridges:
                l1["bridges"] = [
                    {"name": b.get("name", "?"), "between": b.get("bridges_between", [])}
                    for b in bridges[:15]
                ]

            # Surprising connections (anomalous coupling)
            surprising = self.query_surprising_connections()
            if surprising:
                l1["surprising_connections"] = surprising[:10]

            # Knowledge gaps (isolated nodes + untested hotspots)
            gaps = self.query_knowledge_gaps()
            if gaps:
                l1["knowledge_gaps"] = gaps

            # Scan-mode-specific analysis
            if scan_mode in ("pr", "diff") and changed_files:
                radius = self.query_blast_radius(changed_files)
                impacted = radius.get("impacted_nodes", radius.get("nodes", []))
                if impacted:
                    l1["blast_radius"] = [
                        {
                            "name": n.get("name", "?") if isinstance(n, dict) else str(n),
                            "type": n.get("type", "?") if isinstance(n, dict) else "?",
                            "file": n.get("file", "?") if isinstance(n, dict) else "?",
                        }
                        for n in (impacted if isinstance(impacted, list) else [])[:25]
                    ]

                affected = self.query_affected_flows(changed_files)
                if affected:
                    l1["affected_flows"] = [
                        {
                            "name": f.get("name", "?"),
                            "steps": f.get("steps", []),
                        }
                        for f in affected[:10]
                    ]
            else:
                # Full scan: include execution flows
                flows = self.query_flows()
                if flows:
                    l1["flows"] = [
                        {"name": f.get("name", "?"), "entry": f.get("entry_point", "")}
                        for f in flows[:10]
                    ]
        except Exception as e:
            logger.error(f"get_audit_context Layer 1 failed: {e}")

        # --- Layer 2: Business Knowledge Graph ---
        try:
            from backend.services.knowledge_sync import load_business_knowledge
            biz = load_business_knowledge(self)
            if biz:
                result["layer2"] = {
                    "domains": biz.get("business_domains", []),
                    "trust_boundaries": biz.get("trust_boundaries", []),
                    "business_flows": biz.get("business_flows", []),
                }
        except Exception as e:
            logger.debug(f"Layer 2 business knowledge not available: {e}")

        # --- Layer 3: PV History ---
        try:
            ann_file = self.graph_dir / "pv-annotations.json"
            if ann_file.exists():
                with open(ann_file) as f:
                    annotations = json.load(f)
                if annotations:
                    # Summarize recent PVs (last 20)
                    recent = annotations[-20:]
                    result["layer3"]["prior_pvs"] = [
                        {
                            "file_path": a.get("file_path"),
                            "cwe_ids": a.get("cwe_ids", []),
                            "severity": a.get("severity"),
                        }
                        for a in recent
                        if a.get("file_path")
                    ]
                    result["layer3"]["total_pv_count"] = len(annotations)
        except Exception as e:
            logger.debug(f"Layer 3 PV history not available: {e}")

        # Generate human-readable summary for prompt injection
        result["summary_text"] = self._format_audit_context(result, scan_mode)
        return result

    def _format_audit_context(self, ctx: dict, scan_mode: str) -> str:
        """Format audit context dict into scanner-injectable markdown."""
        parts = []

        # Layer 1: Code Structure
        l1 = ctx.get("layer1", {})
        arch = l1.get("architecture", {})
        if arch:
            parts.append("### Architecture Overview")
            overview = arch.get("overview", arch.get("summary", ""))
            if overview:
                parts.append(overview)
            coupling = arch.get("coupling_warnings", [])
            if coupling:
                parts.append(f"\n**Coupling Warnings ({len(coupling)}):**")
                for w in coupling[:5]:
                    parts.append(f"- {w}")

        communities = l1.get("communities", [])
        if communities:
            parts.append(f"\n### Code Modules ({len(communities)} communities)")
            for c in communities[:15]:
                purpose = f": {c['purpose']}" if c.get("purpose") else ""
                parts.append(f"- **{c['name']}** ({c['size']} nodes){purpose}")

        hubs = l1.get("hubs", [])
        if hubs:
            parts.append(f"\n### Hub Nodes (high connectivity, high risk)")
            for h in hubs[:10]:
                parts.append(f"- {h['name']} ({h['callers']} callers)")

        bridges = l1.get("bridges", [])
        if bridges:
            parts.append(f"\n### Bridge Nodes (cross-module coupling)")
            for b in bridges[:10]:
                parts.append(f"- {b['name']}")

        surprising = l1.get("surprising_connections", [])
        if surprising:
            parts.append(f"\n### Surprising Connections (unexpected coupling)")
            for s in surprising[:8]:
                parts.append(f"- {s}")

        gaps = l1.get("knowledge_gaps", [])
        if gaps:
            parts.append(f"\n### Security Blind Spots")
            for g in gaps:
                items = g.get("items", [])
                if g["type"] == "isolated_nodes":
                    parts.append(f"- **{g['count']} isolated nodes** (no callers, potential dead code)")
                elif g["type"] == "untested_hotspots":
                    names = ", ".join(i["name"] for i in items[:5])
                    parts.append(f"- **{g['count']} untested hotspots** (high traffic, no test coverage): {names}")

        if scan_mode in ("pr", "diff"):
            blast = l1.get("blast_radius", [])
            if blast:
                parts.append(f"\n### Blast Radius ({len(blast)} impacted nodes)")
                for n in blast[:15]:
                    parts.append(f"- {n['name']} ({n['type']}) in {n['file']}")

            affected = l1.get("affected_flows", [])
            if affected:
                parts.append(f"\n### Affected Execution Flows ({len(affected)})")
                for f in affected[:8]:
                    steps = f.get("steps", [])
                    step_str = " → ".join(steps[:5]) if isinstance(steps, list) else str(steps)
                    parts.append(f"- **{f['name']}**: {step_str}")

        # Layer 2: Business Context
        l2 = ctx.get("layer2", {})
        domains = l2.get("domains", [])
        if domains:
            parts.append("\n### Business Domain Context")
            for d in domains[:8]:
                tb = d.get("trust_boundary", "")
                critical = " **[SECURITY CRITICAL]**" if d.get("security_critical") else ""
                parts.append(f"- **{d.get('name', '?')}** ({tb}){critical}")
                if d.get("description"):
                    parts.append(f"  {d['description']}")

        trust = l2.get("trust_boundaries", [])
        if trust:
            parts.append(f"\n### Trust Boundaries ({len(trust)})")
            for t in trust[:5]:
                parts.append(f"- {t.get('name', '?')}: {t.get('risk', '')}")

        biz_flows = l2.get("business_flows", [])
        if biz_flows:
            parts.append(f"\n### Sensitive Business Flows ({len(biz_flows)})")
            for f in biz_flows[:5]:
                sensitivity = f.get("data_sensitivity", "")
                parts.append(f"- **{f.get('name', '?')}** (sensitivity: {sensitivity})")

        # Layer 3: PV History
        l3 = ctx.get("layer3", {})
        prior_pvs = l3.get("prior_pvs", [])
        total = l3.get("total_pv_count", 0)
        if prior_pvs:
            parts.append(f"\n### Prior Vulnerability History ({total} total, showing recent {len(prior_pvs)})")
            # Group by CWE
            cwe_map: dict[str, list[str]] = {}
            for pv in prior_pvs:
                for cwe in pv.get("cwe_ids", []):
                    cwe_map.setdefault(cwe, []).append(pv.get("file_path", "?"))
            for cwe, files in sorted(cwe_map.items(), key=lambda x: -len(x[1]))[:10]:
                parts.append(f"- **{cwe}** found in {len(files)} file(s): {', '.join(set(files[:3]))}")

        return "\n".join(parts)

    def get_diff_context(self, workspace_dir: str, changed_files: list[str]) -> str:
        """Get graph context for diff/PR scan prompt injection."""
        self._workspace_dir = workspace_dir
        radius = self.query_blast_radius(changed_files)
        affected = self.query_affected_flows(changed_files)

        parts = []
        impacted = radius.get("impacted_nodes", radius.get("nodes", []))
        if impacted:
            parts.append(f"### Affected Nodes ({len(impacted)})")
            for n in impacted[:20]:
                name = n.get("name", "?") if isinstance(n, dict) else str(n)
                ftype = n.get("type", "?") if isinstance(n, dict) else "?"
                fpath = n.get("file", "?") if isinstance(n, dict) else "?"
                parts.append(f"- {name} ({ftype}) in {fpath}")

        if affected:
            parts.append(f"\n### Affected Execution Flows ({len(affected)})")
            for f in affected[:10]:
                steps = f.get("steps", [])
                step_str = " → ".join(steps) if isinstance(steps, list) else str(steps)
                parts.append(f"- {f.get('name', '?')}: {step_str}")

        return "\n".join(parts) if parts else ""

    def get_full_context(self) -> str:
        """Get graph context for full scan prompt injection."""
        communities = self.query_communities()
        hubs = self.query_hub_nodes()

        parts = []
        if communities:
            parts.append(f"### Code Modules ({len(communities)} communities)")
            for c in communities[:15]:
                size = c.get("node_count", c.get("size", "?"))
                parts.append(f"- {c.get('name', '?')} ({size} nodes)")

        if hubs:
            parts.append(f"\n### Hub Functions ({len(hubs)})")
            for h in hubs[:10]:
                callers = h.get("caller_count", h.get("total_degree", "?"))
                parts.append(f"- {h.get('name', '?')} ({callers} callers)")

        return "\n".join(parts) if parts else ""

    # ------------------------------------------------------------------
    # PV annotation (metadata-based; CRG has no native annotation API)
    # ------------------------------------------------------------------

    def annotate_with_pv(self, pv_list: list) -> None:
        """Record PV annotations in project metadata dir."""
        if not self.graph_dir.exists():
            return
        try:
            ann_file = self.graph_dir / "pv-annotations.json"
            existing = []
            if ann_file.exists():
                with open(ann_file) as f:
                    existing = json.load(f)

            for pv in pv_list:
                existing.append({
                    "file_path": getattr(pv, "file_path", None),
                    "pv_id": getattr(pv, "id", None),
                    "cwe_ids": getattr(pv, "cwe_ids", []),
                    "severity": getattr(pv, "severity", None),
                    "annotated_at": datetime.utcnow().isoformat(),
                })

            with open(ann_file, "w") as f:
                json.dump(existing, f, indent=2)

            metadata = self._load_metadata()
            metadata["pv_count"] = len(existing)
            self._save_metadata(metadata)

        except Exception as e:
            logger.error(f"annotate_with_pv failed: {e}")

    # ------------------------------------------------------------------
    # DB model sync
    # ------------------------------------------------------------------

    def update_project_model(self, db_session) -> None:
        """Sync graph stats to Project DB model."""
        from backend.db.models import Project

        metadata = self._load_metadata()
        if not metadata:
            return

        project = db_session.query(Project).filter_by(id=self.project_id).first()
        if not project:
            return

        project.has_graph = self.graph_db.exists()
        project.graph_node_count = metadata.get("node_count", 0)
        project.graph_edge_count = metadata.get("edge_count", 0)
        project.graph_last_updated = datetime.utcnow()
        project.graph_branch = metadata.get("branch")
        project.graph_commit_sha = metadata.get("commit_sha")
        db_session.commit()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _fetch_crg_stats(self, workspace_dir: str) -> dict:
        """Get accurate stats from CRG list_graph_stats."""
        try:
            from code_review_graph.tools import list_graph_stats
            return list_graph_stats(repo_root=Path(workspace_dir))
        except Exception:
            return {}

    def _is_stale(self) -> bool:
        metadata = self._load_metadata()
        if not metadata:
            return True
        last = metadata.get("last_updated")
        if not last:
            return True
        try:
            then = datetime.fromisoformat(last)
            return (datetime.utcnow() - then).total_seconds() > 3600
        except (ValueError, TypeError):
            return True

    def _save_metadata(self, stats: dict) -> None:
        self.graph_dir.mkdir(parents=True, exist_ok=True)
        with open(self.metadata_file, "w") as f:
            json.dump(stats, f, indent=2)

    def _load_metadata(self) -> dict:
        if not self.metadata_file.exists():
            return {}
        try:
            with open(self.metadata_file) as f:
                return json.load(f)
        except Exception:
            return {}

    @staticmethod
    def _get_current_branch(workspace_dir: str) -> str:
        try:
            import subprocess
            result = subprocess.run(
                ["git", "rev-parse", "--abbrev-ref", "HEAD"],
                capture_output=True, text=True, cwd=workspace_dir, timeout=5,
            )
            return result.stdout.strip() or "unknown"
        except Exception:
            return "unknown"

    @staticmethod
    def _get_current_commit(workspace_dir: str) -> str:
        try:
            import subprocess
            result = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                capture_output=True, text=True, cwd=workspace_dir, timeout=5,
            )
            return result.stdout.strip()[:40] or "unknown"
        except Exception:
            return "unknown"
