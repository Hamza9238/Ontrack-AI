"""Phase 5 System Architecture Analyzer: dependency graphs, Ca/Ce coupling, layer violations, and Mermaid diagrams."""

from __future__ import annotations

import ast
import os
from pathlib import Path
import re

import networkx as nx

from ontrack.architecture.models import (
    ArchitectureAuditResult,
    ArchitectureIssue,
    ModuleMetric,
)
from ontrack.discovery.scanner import IGNORED_DIRS

_ROUTE_DECORATOR_RE = re.compile(r"""@(?:app|router)\.(?:get|post|put|patch|delete)\(""")
_RAW_SQL_OR_ORM_RE = re.compile(r"\b(?:execute\(|session\.query\(|select\(|sqlite3\.connect\(|cursor\.execute\()")


def _is_test_rel(rel: str) -> bool:
    lower = rel.lower()
    parts = lower.split("/")
    name = parts[-1]
    if any(seg in {"tests", "test", "__tests__", "spec", "benchmarks"} for seg in parts[:-1]):
        return True
    return name.startswith("test_") or name.endswith("_test.py")


def _classify_module_role(mod: str, rel: str, content: str) -> str:
    lower = f"{mod} {rel}".lower()
    if any(tok in lower for tok in ("route", "router", "endpoint", "controller", "views", "api/", "main.py")):
        if _ROUTE_DECORATOR_RE.search(content) or "FastAPI(" in content or "APIRouter(" in content:
            return "api"
    if any(tok in lower for tok in ("model", "schema", "db", "database", "repo", "repository", "storage", "migration")):
        return "database"
    if any(tok in lower for tok in ("auth", "identity", "permission", "rbac", "jwt", "security")):
        return "auth"
    if any(tok in lower for tok in ("service", "usecase", "workflow", "orchestrator", "engine")):
        return "service"
    if any(tok in lower for tok in ("domain", "entity", "entities")):
        return "domain"
    if any(tok in lower for tok in ("cli", "cmd")):
        return "cli"
    if any(tok in lower for tok in ("config", "settings")):
        return "config"
    return "general"


class ArchitectureAnalyzer:
    """Builds a NetworkX dependency graph, computes coupling metrics, detects layering violations, and renders Mermaid."""

    def __init__(
        self,
        *,
        max_efferent_coupling: int = 12,
        max_module_lines: int = 800,
    ) -> None:
        self._max_ce = max_efferent_coupling
        self._max_lines = max_module_lines

    def _module_name(self, root: Path, path: Path) -> str:
        rel = path.relative_to(root).with_suffix("")
        parts = list(rel.parts)
        if parts and parts[0] == "src":
            parts = parts[1:]
        if parts and parts[-1] == "__init__":
            parts = parts[:-1]
        return ".".join(parts)

    def _build_mermaid(self, graph: nx.DiGraph, roles: dict[str, str]) -> str:
        lines = ["flowchart LR"]
        node_ids: dict[str, str] = {}
        for idx, node in enumerate(sorted(graph.nodes()), start=1):
            nid = f"M{idx}"
            node_ids[node] = nid
            role = roles.get(node, "general")
            lines.append(f'    {nid}["{node} ({role})"]')
        for src, dst in sorted(graph.edges()):
            if src in node_ids and dst in node_ids:
                lines.append(f"    {node_ids[src]} --> {node_ids[dst]}")
        return "\n".join(lines)

    def analyze(self, project_root: Path) -> ArchitectureAuditResult:
        root = project_root.resolve()
        py_files: list[Path] = []
        for curr_root, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
            curr = Path(curr_root)
            for fname in sorted(files):
                if not fname.endswith(".py"):
                    continue
                fpath = curr / fname
                rel = fpath.relative_to(root).as_posix()
                if not _is_test_rel(rel):
                    py_files.append(fpath)

        mod_to_path: dict[str, Path] = {}
        mod_to_rel: dict[str, str] = {}
        mod_contents: dict[str, str] = {}
        mod_trees: dict[str, ast.AST] = {}
        mod_roles: dict[str, str] = {}

        for p in py_files:
            mod = self._module_name(root, p)
            if not mod:
                continue
            rel = p.relative_to(root).as_posix()
            try:
                content = p.read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(content, filename=rel)
            except (OSError, SyntaxError):
                continue
            mod_to_path[mod] = p
            mod_to_rel[mod] = rel
            mod_contents[mod] = content
            mod_trees[mod] = tree
            mod_roles[mod] = _classify_module_role(mod, rel, content)

        graph = nx.DiGraph()
        for mod in mod_to_rel:
            graph.add_node(mod)

        for mod, tree in mod_trees.items():
            p = mod_to_path[mod]
            pkg_parts = mod.split(".")
            base_pkg = pkg_parts if p.name == "__init__.py" else pkg_parts[:-1]

            for node in ast.walk(tree):
                targets: list[str] = []
                if isinstance(node, ast.Import):
                    targets.extend(a.name for a in node.names)
                elif isinstance(node, ast.ImportFrom):
                    if node.level > 0:
                        up = node.level - 1
                        prefix = base_pkg[: len(base_pkg) - up] if up <= len(base_pkg) else []
                        if node.module:
                            targets.append(".".join(prefix + node.module.split(".")))
                        else:
                            targets.extend(".".join(prefix + [a.name]) for a in node.names)
                    elif node.module:
                        targets.append(node.module)
                        targets.extend(f"{node.module}.{a.name}" for a in node.names)

                for t in targets:
                    if t in mod_to_rel and t != mod:
                        graph.add_edge(mod, t)
                    else:
                        parts = t.split(".")
                        for cut in range(len(parts) - 1, 0, -1):
                            cand = ".".join(parts[:cut])
                            if cand in mod_to_rel and cand != mod:
                                graph.add_edge(mod, cand)
                                break

        cycles = sorted(
            [sorted(c) for c in nx.simple_cycles(graph)],
            key=lambda c: (len(c), c),
        )

        metrics: list[ModuleMetric] = []
        issues: list[ArchitectureIssue] = []

        # 1. Circular dependencies
        for cycle in cycles[:10]:
            c_str = " -> ".join(cycle + [cycle[0]])
            issues.append(
                ArchitectureIssue(
                    rule_id="ARCH-001",
                    severity="high",
                    category="cycle",
                    title=f"Circular architecture dependency ({c_str})",
                    description=f"Modules form a dependency cycle ({c_str}), breaking clean layered architecture.",
                    file_path=mod_to_rel.get(cycle[0]),
                    modules=cycle,
                    recommendation="Extract shared contracts into a domain module or invert dependencies.",
                )
            )

        # 2. Per-module coupling, god modules, and API-to-DB layering violations
        for mod in sorted(graph.nodes()):
            ca = graph.in_degree(mod)
            ce = graph.out_degree(mod)
            instability = round(ce / (ca + ce), 3) if (ca + ce) > 0 else 0.0
            content = mod_contents[mod]
            tree = mod_trees[mod]
            line_count = len(content.splitlines())
            func_count = sum(
                1 for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            )
            class_count = sum(1 for n in ast.walk(tree) if isinstance(n, ast.ClassDef))
            role = mod_roles[mod]
            rel = mod_to_rel[mod]

            metrics.append(
                ModuleMetric(
                    module=mod,
                    file_path=rel,
                    role=role,
                    afferent_coupling=ca,
                    efferent_coupling=ce,
                    instability=instability,
                    line_count=line_count,
                    function_count=func_count,
                    class_count=class_count,
                )
            )

            # Excessive efferent coupling (fan-out)
            if ce > self._max_ce:
                issues.append(
                    ArchitectureIssue(
                        rule_id="ARCH-002",
                        severity="medium",
                        category="coupling",
                        title=f"Excessive efferent coupling in '{mod}' (Ce={ce} > {self._max_ce})",
                        description=(
                            f"Module '{mod}' ({rel}) directly depends on {ce} internal modules, "
                            "creating high fragility and change-amplification risk."
                        ),
                        file_path=rel,
                        modules=[mod],
                        recommendation="Split responsibilities into cohesive sub-services or introduce facade interfaces.",
                    )
                )

            # God module size warning
            if line_count > self._max_lines:
                issues.append(
                    ArchitectureIssue(
                        rule_id="ARCH-003",
                        severity="medium",
                        category="god_module",
                        title=f"Oversized god module '{mod}' ({line_count} lines)",
                        description=(
                            f"Module '{mod}' ({rel}) spans {line_count} lines ({func_count} functions, "
                            f"{class_count} classes), harming readability and testability."
                        ),
                        file_path=rel,
                        modules=[mod],
                        recommendation="Decompose the module along domain boundaries into smaller focused units.",
                    )
                )

            # Separation-of-concerns violation: API route handler directly executing DB queries
            if role == "api" and _RAW_SQL_OR_ORM_RE.search(content):
                # Check whether it bypasses a service/repository layer
                issues.append(
                    ArchitectureIssue(
                        rule_id="ARCH-004",
                        severity="medium",
                        category="layer_violation",
                        title=f"API layer directly executes database queries in '{mod}'",
                        description=(
                            f"API module '{mod}' ({rel}) mixes HTTP route handling with direct database "
                            "query execution, tightening coupling between transport and persistence layers."
                        ),
                        file_path=rel,
                        modules=[mod],
                        recommendation="Move database queries behind a dedicated repository/service layer injected into route handlers.",
                    )
                )

            # Domain layer importing API/CLI presentation layer (inverted dependency)
            if role == "domain":
                bad_deps = [
                    dst for dst in graph.successors(mod) if mod_roles.get(dst) in {"api", "cli"}
                ]
                if bad_deps:
                    issues.append(
                        ArchitectureIssue(
                            rule_id="ARCH-005",
                            severity="high",
                            category="layer_violation",
                            title=f"Domain module '{mod}' depends on presentation layer ({', '.join(bad_deps)})",
                            description=(
                                f"Core domain module '{mod}' imports API/CLI module(s) {bad_deps}, "
                                "violating dependency inversion."
                            ),
                            file_path=rel,
                            modules=[mod, *bad_deps],
                            recommendation="Keep domain modules free of transport/CLI dependencies; depend on abstractions instead.",
                        )
                    )

        # Determine architectural style heuristically
        compose_files = [
            root / name for name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml")
            if (root / name).is_file()
        ]
        top_packages = {m.split(".")[0] for m in graph.nodes()}
        unique_roles = set(mod_roles.values())
        if len(compose_files) > 0 and len(top_packages) >= 3:
            style = "multi_service"
        elif {"api", "service", "database"}.issubset(unique_roles) or {"domain", "service"}.issubset(unique_roles):
            style = "layered_modular_monolith"
        elif len(graph.nodes()) <= 4:
            style = "compact_monolith"
        else:
            style = "monolith"

        mermaid = self._build_mermaid(graph, mod_roles) if graph.number_of_nodes() > 0 else ""

        return ArchitectureAuditResult(
            project_name=root.name,
            detected_style=style,
            module_count=graph.number_of_nodes(),
            edge_count=graph.number_of_edges(),
            cycles=cycles,
            modules=metrics,
            issues=issues,
            mermaid_diagram=mermaid,
        )
