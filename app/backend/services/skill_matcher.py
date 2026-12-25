"""Evidence-based selection for static source review. Never execute repository files."""
import ast
import json
import os
import re
import tomllib
from pathlib import Path

from backend.db.models import ProjectSkill, SkillMapping
from backend.services.skill_content import scan_skill_text
from backend.services.skill_registry import get_json_list, skill_matches
from backend.services.source_languages import EXCLUDED

# Normalize ecosystem-specific imports to the technology named in descriptions.
TECHNOLOGIES = {
    "langchain": ("langchain", "@langchain"),
    "langgraph": ("langgraph", "@langchain/langgraph"),
    "openai agents": ("openai-agents", "@openai/agents"),
    "mcp": ("mcp", "@modelcontextprotocol/sdk"),
    "dify": ("dify-plugin", "@langgenius/dify"),
    "spring": ("org.springframework",),
    "fastapi": ("fastapi",), "django": ("django",), "flask": ("flask",),
    "express": ("express",), "react": ("react",), "vue": ("vue",),
}


def _packages(path, source):
    if path.name == "package.json":
        obj = json.loads(source)
        if isinstance(obj, dict):
            for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                if isinstance(obj.get(key), dict):
                    yield from obj[key]
    elif path.name in {"requirements.txt", "pyproject.toml"}:
        lines = source.splitlines()
        if path.name == "pyproject.toml":
            obj = tomllib.loads(source)
            lines = obj.get("project", {}).get("dependencies", [])
        for line in lines:
            match = re.match(r"^\s*([a-zA-Z0-9][\w.-]*)", str(line))
            if match:
                yield match[1]
    elif path.suffix == ".py":
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Import):
                yield from (alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
                yield node.module
    elif path.suffix == ".java":
        yield from re.findall(r"(?m)^\s*import\s+(?:static\s+)?([\w.]+)", source)
    else:
        yield from re.findall(r"""(?m)^\s*(?:import\s+(?:[^'";\n]+?\s+from\s+)?|(?:const|let|var)\s+[^=\n]+=\s*require\(\s*)['"]([^'"]+)""", source)


def workspace_evidence(directory):
    evidence = {}
    if not directory:
        return evidence
    root = Path(directory)
    remaining = 24 * 1024 * 1024
    for parent, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDED and not d.startswith(".")
                         and not Path(parent, d).is_symlink() and d != "output")
        for name in sorted(files):
            path = Path(parent, name)
            if name not in {"package.json", "requirements.txt", "pyproject.toml"} and path.suffix not in {
                ".java", ".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
            }:
                continue
            try:
                if path.is_symlink() or not path.is_file() or path.stat().st_size > 256 * 1024:
                    continue
                if remaining <= 0:
                    return evidence
                with path.open("rb") as stream:
                    data = stream.read(min(remaining, 256 * 1024) + 1)
                remaining -= len(data)
                for package in _packages(path, data.decode("utf-8-sig")):
                    value = package.lower().replace("_", "-")
                    if name in {"package.json", "requirements.txt", "pyproject.toml"} and re.fullmatch(
                        r"[@a-z0-9][a-z0-9@./-]{2,99}", value
                    ):
                        evidence.setdefault(value, path.relative_to(root).as_posix())
                    for tech, aliases in TECHNOLOGIES.items():
                        if any(value == alias or value.startswith(tuple(alias + sep for sep in "./-"))
                               for alias in aliases):
                            evidence.setdefault(tech, str(path.relative_to(root).as_posix()))
            except (OSError, ValueError, SyntaxError, RecursionError, AttributeError, TypeError):
                continue
    return evidence


def select_review_skills(db, project_id, workspace_dir, override=None):
    evidence = workspace_evidence(workspace_dir)
    links = db.query(ProjectSkill).filter_by(project_id=project_id).order_by(
        ProjectSkill.is_primary.desc(), ProjectSkill.priority.desc(), ProjectSkill.id
    ).all() if project_id else []
    bound = [link.skill_id for link in links]
    catalog = db.query(SkillMapping).filter_by(is_active=True).order_by(
        SkillMapping.priority.desc(), SkillMapping.id
    ).all()
    ranked = []
    for skill in catalog:
        if not skill_matches(skill, purpose="sast_review"):
            continue
        if not (skill.is_bundled or skill.created_by is None or skill.id in bound):
            continue
        description = (skill.description or "").casefold()
        frameworks = {v.casefold() for v in get_json_list(skill, "frameworks")}
        hits = [tech for tech in evidence if re.search(
            r"(?<![a-z0-9])" + re.escape(tech) + r"(?![a-z0-9])", description
        ) and (not frameworks or tech in frameworks)]
        explicit = skill.skill_name == override
        if explicit or hits:
            rank = (not explicit, bound.index(skill.id) if skill.id in bound else len(bound), -len(hits))
            ranked.append((rank, skill, hits, explicit))

    covered = set()
    selected = []
    for _, skill, hits, explicit in sorted(ranked, key=lambda item: item[0]):
        scope = (skill.description.strip().casefold() if skill.description else "", tuple(sorted(hits)))
        if not explicit and scope in covered:
            continue
        if not scan_skill_text(skill.skill_name):
            continue
        reason = "任务指定" if explicit else "描述匹配"
        matches = [f"{tech}（{evidence[tech]}）" for tech in hits]
        selected.append({
            "name": skill.skill_name, "reason": " · ".join([reason, *matches]),
            "skill_type": skill.skill_type, "project_bound": skill.id in bound,
        })
        covered.add(scope)
    return selected
