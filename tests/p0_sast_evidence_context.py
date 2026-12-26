"""Offline regression tests for P0-2: uncapped CRG call-edge lookup & SAST semantic blue-team context slicing."""

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

APP_DIR = str(Path(__file__).resolve().parents[1] / "app")
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

from backend.services.graph_builder import GraphBuilder  # noqa: E402
from backend.services.sast_context_slicer import (  # noqa: E402
    build_semantic_source_context,
    slice_brace_language_context,
    slice_python_context,
)
from backend.services.sast_evidence import (  # noqa: E402
    _has_call_edge,
    call_edges,
    inspect_finding,
)


def _create_large_crg_db(workspace: Path, *, node_count: int = 750) -> Path:
    """Create a synthetic CRG SQLite DB exceeding the 500-node UI visualization cap."""
    crg_dir = workspace / ".code-review-graph"
    crg_dir.mkdir(parents=True, exist_ok=True)
    db_path = crg_dir / "graph.db"
    conn = sqlite3.connect(str(db_path))
    cur = conn.cursor()
    cur.executescript("""
        CREATE TABLE communities (id INTEGER PRIMARY KEY, size INTEGER, dominant_language TEXT);
        CREATE TABLE community_summaries (community_id INTEGER, name TEXT, purpose TEXT, key_symbols TEXT);
        CREATE TABLE nodes (
            id INTEGER PRIMARY KEY,
            kind TEXT,
            name TEXT,
            qualified_name TEXT,
            file_path TEXT,
            community_id INTEGER,
            line_start INTEGER,
            line_end INTEGER
        );
        CREATE TABLE risk_index (
            node_id INTEGER PRIMARY KEY,
            risk_score REAL,
            caller_count INTEGER,
            test_coverage REAL
        );
        CREATE TABLE edges (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_qualified TEXT,
            target_qualified TEXT,
            kind TEXT
        );
    """)
    cur.execute("INSERT INTO communities VALUES (1, ?, 'python')", (node_count,))
    cur.execute("INSERT INTO community_summaries VALUES (1, 'core', 'core', '[]')")

    # First 600 high-caller-count decoy nodes so UI query_graph_data(max_nodes=500) truncates nodes > 500
    for i in range(1, 601):
        qn = f"pkg.decoy.fn_{i}"
        cur.execute(
            "INSERT INTO nodes VALUES (?, 'Function', ?, ?, 'decoy.py', 1, 1, 2)",
            (i, f"fn_{i}", qn),
        )
        cur.execute("INSERT INTO risk_index VALUES (?, 10.0, 999, 0.0)", (i,))

    # Real target nodes at id=700 and id=701 with caller_count=0 (excluded from top-500!)
    cur.execute(
        "INSERT INTO nodes VALUES (700, 'Function', 'delete_order', 'com.acme.OrderController.delete_order', 'OrderController.java', 1, 10, 45)"
    )
    cur.execute("INSERT INTO risk_index VALUES (700, 0.1, 0, 0.0)")
    cur.execute(
        "INSERT INTO nodes VALUES (701, 'Function', 'checkAdminPermission', 'com.acme.AuthGuard.checkAdminPermission', 'AuthGuard.java', 1, 1, 12)"
    )
    cur.execute("INSERT INTO risk_index VALUES (701, 0.1, 0, 0.0)")
    cur.execute(
        "INSERT INTO nodes VALUES (702, 'Function', 'formatLog', 'com.acme.LogUtil.formatLog', 'LogUtil.java', 1, 1, 8)"
    )
    cur.execute("INSERT INTO risk_index VALUES (702, 0.1, 0, 0.0)")
    cur.execute(
        "INSERT INTO edges (source_qualified, target_qualified, kind) VALUES "
        "('com.acme.OrderController.delete_order', 'com.acme.AuthGuard.checkAdminPermission', 'CALLS'),"
        "('com.acme.OrderController.delete_order', 'com.acme.LogUtil.formatLog', 'CALLS')"
    )
    conn.commit()
    conn.close()
    return db_path


class TestUncappedGraphCallEdges(unittest.TestCase):
    def test_large_graph_does_not_truncate_call_edges_beyond_500_nodes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            graph_meta_root = root / "_graph_meta"
            workspace = root / "repo"
            workspace.mkdir()
            _create_large_crg_db(workspace, node_count=750)

            meta_dir = graph_meta_root / "42"
            meta_dir.mkdir(parents=True)
            (meta_dir / "metadata.json").write_text(
                json.dumps({"workspace_dir": str(workspace)}),
                encoding="utf-8",
            )

            with patch.object(GraphBuilder, "GRAPH_DIR", graph_meta_root):
                builder = GraphBuilder(42)
                # Confirm old UI visualization query WOULD truncate node 700/701
                ui_graph = builder.query_graph_data()
                ui_names = {n["qualified_name"] for n in ui_graph["nodes"]}
                self.assertNotIn("com.acme.OrderController.delete_order", ui_names)

                # New uncapped query_call_edges & call_edges MUST find the edge
                edges = call_edges(42, workspace)
                self.assertIn(
                    ("com.acme.OrderController.delete_order", "com.acme.AuthGuard.checkAdminPermission"),
                    edges,
                )
                # Short-name suffix match also resolves cleanly
                self.assertTrue(_has_call_edge(edges, "OrderController.delete_order", "AuthGuard.checkAdminPermission"))
                self.assertFalse(_has_call_edge(edges, "OrderController.delete_order", "NonExistent.method"))

                # 1-hop callee lookup prioritizes security helper (AuthGuard) before LogUtil
                callees = builder.query_callee_locations("OrderController.java", 30, limit=2)
                self.assertEqual(len(callees), 2)
                self.assertEqual(callees[0]["file"], "AuthGuard.java")
                self.assertEqual(callees[1]["file"], "LogUtil.java")


class TestSemanticContextSlicing(unittest.TestCase):
    def test_python_long_handler_includes_decorator_signature_head_guard_and_class_header(self):
        lines = [
            "class AdminOrderView(APIView):",
            "    permission_classes = [IsAdminUser]",
            "    throttle_scope = 'admin'",
            "",
            "    @require_mfa",
            "    def post(self, request, order_id):",
            "        if not request.user.is_staff:",
            "            raise PermissionError('forbidden')",
            "        # filler lines simulating a long handler (> 60 lines)",
            *[f"        step_{i} = {i}" for i in range(1, 65)],
            "        raw_sql = f'DELETE FROM orders WHERE id = {order_id}'",
            "        cursor.execute(raw_sql)",
            "        return {'ok': True}",
        ]
        source = "\n".join(lines)
        sink_line = len(lines) - 1  # cursor.execute(raw_sql)
        selected = slice_python_context(source, lines, sink_line)

        # Must capture class header + permission_classes (lines 1-2)
        self.assertIn(1, selected)
        self.assertIn(2, selected)
        # Must capture method decorator, signature, and head permission check (lines 5-8)
        self.assertIn(5, selected)
        self.assertIn(6, selected)
        self.assertIn(7, selected)
        self.assertIn(8, selected)
        # Must capture sink line and surrounding local context
        self.assertIn(sink_line, selected)
        self.assertIn(sink_line - 1, selected)

    def test_java_spring_controller_includes_class_and_method_annotations_far_above_sink(self):
        java_lines = [
            "package com.acme;",
            "",
            "@RestController",
            "@RequestMapping(\"/api/admin\")",
            "@PreAuthorize(\"hasRole('ADMIN')\")",
            "public class OrderController {",
            "    private final OrderRepo repo;",
            "",
            "    @PostMapping(\"/delete\")",
            "    public ResponseEntity<Void> deleteOrder(@RequestParam Long id) {",
            "        if (!SecurityContext.isAdmin()) {",
            "            throw new AccessDeniedException(\"denied\");",
            "        }",
            *[f"        int v{i} = {i};" for i in range(1, 25)],
            "        repo.deleteById(id);",
            "        return ResponseEntity.ok().build();",
            "    }",
            "}",
        ]
        source = "\n".join(java_lines)
        sink_line = next(i for i, l in enumerate(java_lines, 1) if "repo.deleteById" in l)
        selected = slice_brace_language_context(source, java_lines, sink_line, ".java")

        # Class-level @RestController, @RequestMapping, @PreAuthorize MUST be visible
        self.assertIn(3, selected)
        self.assertIn(4, selected)
        self.assertIn(5, selected)
        # Method-level @PostMapping, signature, and early guard MUST be visible (even >20 lines above sink)
        self.assertIn(9, selected)
        self.assertIn(10, selected)
        self.assertIn(11, selected)
        self.assertIn(sink_line, selected)

    def test_express_router_includes_top_level_auth_middleware(self):
        js_lines = [
            "const express = require('express');",
            "const router = express.Router();",
            "router.use(requireSessionAuth);",
            *[f"// padding {i}" for i in range(1, 35)],
            "router.post('/export', (req, res) => {",
            "  const file = req.body.name;",
            "  res.sendFile(file);",
            "});",
        ]
        source = "\n".join(js_lines)
        sink_line = next(i for i, l in enumerate(js_lines, 1) if "res.sendFile" in l)
        selected = slice_brace_language_context(source, js_lines, sink_line, ".js")
        self.assertIn(3, selected)
        self.assertIn(sink_line, selected)

    def test_inspect_finding_orders_red_anchors_first_and_includes_safe_callees_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "app.py").write_text(
                "@login_required\n"
                "def handler(req):\n"
                "    check_owner(req)\n"
                + "".join(f"    x{i} = {i}\n" for i in range(1, 20))
                + "    return open_record(req.id)\n",
                encoding="utf-8",
            )
            (root / "auth.py").write_text(
                "def check_owner(req):\n"
                "    if req.user_id != req.target_owner:\n"
                "        raise PermissionError('not owner')\n",
                encoding="utf-8",
            )
            secret_outside = root.parent / "secret.py"
            secret_outside.write_text("SECRET = 'must-not-read'\n", encoding="utf-8")

            class StubGraph:
                def query_callee_locations(self, file_path, line_number, *, limit=3):
                    return [
                        {"file": "auth.py", "line_start": 1, "line_end": 3},
                        {"file": "../secret.py", "line_start": 1, "line_end": 1},
                    ]

            sink_line = 23  # return open_record(req.id)
            finding = {
                "title": "潜在越权读取",
                "file_path": "app.py",
                "line_number": sink_line,
                "source_anchors": [
                    {
                        "role": "effect",
                        "file": "app.py",
                        "line": sink_line,
                        "quote": "return open_record(req.id)",
                    }
                ],
            }
            review = inspect_finding(root, finding, set(), graph_builder=StubGraph())
            ctx = review["source_context"]
            self.assertTrue(len(ctx) > 10)
            # Invariant: matched red anchor MUST be at index 0
            self.assertEqual(ctx[0]["file"], "app.py")
            self.assertEqual(ctx[0]["line"], sink_line)
            # Enclosing decorator & guard from 20+ lines earlier MUST be included
            app_lines = {item["line"] for item in ctx if item["file"] == "app.py"}
            self.assertIn(1, app_lines)
            self.assertIn(2, app_lines)
            self.assertIn(3, app_lines)
            # Safe 1-hop callee auth.py included, path traversal ../secret.py blocked
            files_in_ctx = {item["file"] for item in ctx}
            self.assertIn("auth.py", files_in_ctx)
            self.assertNotIn("../secret.py", files_in_ctx)
            self.assertFalse(any("must-not-read" in item["quote"] for item in ctx))

    def test_broken_syntax_and_non_code_fallback_safely(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "broken.py").write_text(
                "def oops(:\n" + "".join(f"line_{i} = {i}\n" for i in range(2, 30)),
                encoding="utf-8",
            )
            anchors = [{"file": "broken.py", "line": 20, "matched": True}]
            ctx = build_semantic_source_context(root, anchors)
            lines = {item["line"] for item in ctx}
            # Fallback +/-15 includes line 5..29 without raising
            self.assertIn(20, lines)
            self.assertIn(10, lines)
            self.assertIn(29, lines)


if __name__ == "__main__":
    unittest.main()
