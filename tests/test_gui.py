"""API tests for the local browser GUI backend (temporary directories only)."""

from __future__ import annotations

import http.client
import json
import logging
import re
import socket
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from emptydirs.attribution import AttributionEngine  # noqa: E402
from emptydirs.config import AppConfig, load_config  # noqa: E402
from emptydirs.gui import PortAllocationError, _port_candidates, create_gui_server  # noqa: E402


class GuiServerCase(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="edt-gui-", ignore_cleanup_errors=True)
        self.base = Path(self._td.name)
        self.root = self.base / "root"
        self.root.mkdir()
        self.db_path = self.base / "history.db"
        self.whitelist_path = self.base / "whitelist.txt"
        self.config = AppConfig(
            repo_root=self.base,
            config_path=self.base / "config.json",
            db_path=self.db_path,
            whitelist_path=self.whitelist_path,
            log_dir=self.base / "logs",
        )
        self.server = create_gui_server(
            self.config,
            roots_override=[str(self.root)],
            sandbox=True,
            port=0,
            logger=logging.getLogger("edt-test-gui"),
            attribution_engine=AttributionEngine(apps=[]),
        )
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self.thread.start()
        self.port = self.server.server_port
        self._state = self.request("GET", "/api/state")[1]
        self.token = self._state["csrf_token"]

    def tearDown(self) -> None:
        if getattr(self, "thread", None) and self.thread.is_alive():
            self.server.shutdown()
            self.thread.join(timeout=5)
        if getattr(self, "server", None):
            self.server.server_close()
        self._td.cleanup()

    def request(self, method: str, path: str, body=None, *, token: bool = True, host=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        headers = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token and getattr(self, "token", None):
            headers["X-CSRF-Token"] = self.token
        if host is not None:
            headers["Host"] = host
        try:
            conn.request(method, path, body=data, headers=headers)
            response = conn.getresponse()
            raw = response.read()
            status = response.status
            content_type = response.getheader("Content-Type", "")
        finally:
            conn.close()
        if "application/json" in content_type:
            return status, json.loads(raw.decode("utf-8"))
        return status, raw.decode("utf-8", errors="replace")

    def scan(self, **options):
        status, payload = self.request("POST", "/api/scan", options)
        self.assertEqual(status, 200, payload)
        return payload["scan"]

    def mkdir(self, name: str) -> Path:
        path = self.root / name
        path.mkdir(parents=True, exist_ok=True)
        return path

    def annotate(self, directory_id: int, *, confidence: str = "high", notes: str = "测试备注"):
        status, payload = self.request(
            "POST",
            "/api/annotate",
            {
                "directory_id": directory_id,
                "source": "示例来源",
                "confidence": confidence,
                "evidence": "用于自动化测试的无害化来源依据",
                "notes": notes,
            },
        )
        return status, payload


class GuiApiTests(GuiServerCase):
    def test_static_gui_assets_are_served(self) -> None:
        status, html = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("根目录空目录清理", html)
        status, css = self.request("GET", "/static/style.css")
        self.assertEqual(status, 200)
        self.assertGreater(len(css), 1000)
        status, js = self.request("GET", "/static/app.js")
        self.assertEqual(status, 200)
        self.assertIn("fetch", js)
        urls = re.findall(r"https?://[^\s\"'<>]+", html + css + js)
        self.assertTrue(all(url.startswith("http://www.w3.org/2000/svg") for url in urls), urls)

    def test_state_and_csrf_guard(self) -> None:
        self.assertTrue(self._state["ok"])
        self.assertIn("csrf_token", self._state)
        self.assertTrue(self._state["safety"]["known_source_required"])
        echo = self.mkdir("Echo")
        status, payload = self.request("POST", "/api/scan", {})
        self.assertEqual(status, 200, payload)
        self.assertIn(str(echo), [c["path"] for c in payload["scan"]["candidates"]])

        # A POST without the per-launch CSRF token must be rejected.
        status, payload = self.request("POST", "/api/scan", {}, token=False)
        self.assertEqual(status, 403)
        self.assertFalse(payload["ok"])

        # DNS-rebinding-style Host header is rejected too.
        status, payload = self.request("GET", "/api/history", host="evil.example")
        self.assertEqual(status, 403)
        self.assertFalse(payload["ok"])

    def test_unknown_source_blocks_delete_until_annotated(self) -> None:
        target = self.mkdir("GuiUnknown")
        scan = self.scan()
        candidate = next(c for c in scan["candidates"] if c["path"] == str(target))
        self.assertEqual(candidate["source"]["confidence"], "unknown")
        self.assertFalse(candidate["deletable_by_tool"])
        self.assertTrue(any("来源未确认" in reason for reason in candidate["delete_block_reasons"]))
        directory_id = candidate["directory_id"]

        status, payload = self.request("POST", "/api/delete", {"directory_id": directory_id, "confirm": True})
        self.assertEqual(status, 409)
        self.assertTrue(target.exists())

        status, payload = self.annotate(directory_id)
        self.assertEqual(status, 200, payload)
        self.assertEqual(payload["record"]["source"]["confidence"], "high")
        self.assertEqual(payload["record"]["notes"], "测试备注")
        refreshed = next(c for c in payload["scan"]["candidates"] if c["directory_id"] == directory_id)
        self.assertTrue(refreshed["deletable_by_tool"])
        self.assertEqual(refreshed["delete_block_reasons"], [])

        status, payload = self.request("POST", "/api/delete", {"directory_id": directory_id, "confirm": True})
        self.assertEqual(status, 200, payload)
        self.assertFalse(target.exists())
        self.assertIn(str(target), payload["scan"]["deleted"])
        conn = sqlite3.connect(self.db_path)
        try:
            row = conn.execute(
                "SELECT last_state, last_decision, deletion_count FROM directories WHERE id=?",
                (directory_id,),
            ).fetchone()
        finally:
            conn.close()
        self.assertEqual(row, ("missing", "deleted", 1))

    def test_responses_close_connections_to_avoid_single_thread_starvation(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET", "/api/state", headers={"Connection": "keep-alive"})
            response = conn.getresponse()
            response.read()
            self.assertEqual(response.status, 200)
            self.assertEqual((response.getheader("Connection") or "").lower(), "close")
        finally:
            conn.close()

    def test_delete_requires_confirm_flag(self) -> None:
        target = self.mkdir("NoConfirm")
        scan = self.scan()
        candidate = next(c for c in scan["candidates"] if c["path"] == str(target))
        directory_id = candidate["directory_id"]
        self.assertEqual(self.annotate(directory_id)[0], 200)
        for body in ({"directory_id": directory_id}, {"directory_id": directory_id, "confirm": False}):
            status, payload = self.request("POST", "/api/delete", body)
            self.assertEqual(status, 400)
            self.assertFalse(payload["ok"])
            self.assertTrue(target.exists())

    def test_ads_directory_stays_blocked_after_annotation(self) -> None:
        target = self.mkdir("GuiAds")
        with open(f"{target}:demo-marker", "wb") as handle:
            handle.write(b"harmless")
        scan = self.scan()
        candidate = next(c for c in scan["candidates"] if c["path"] == str(target))
        directory_id = candidate["directory_id"]
        self.assertTrue(candidate["has_ads"])
        self.assertEqual(self.annotate(directory_id)[0], 200)
        status, payload = self.request("POST", "/api/scan", {})
        self.assertEqual(status, 200)
        candidate = next(c for c in payload["scan"]["candidates"] if c["directory_id"] == directory_id)
        self.assertTrue(candidate["has_ads"])
        self.assertFalse(candidate["deletable_by_tool"])
        self.assertTrue(any("ADS" in reason for reason in candidate["delete_block_reasons"]))
        status, payload = self.request("POST", "/api/delete", {"directory_id": directory_id, "confirm": True})
        self.assertEqual(status, 409)
        self.assertTrue(target.exists())

    def test_keep_whitelist_and_history(self) -> None:
        keep = self.mkdir("GuiKeep")
        whitelist_this = self.mkdir("GuiWhitelist")
        scan = self.scan()
        by_path = {c["path"]: c for c in scan["candidates"]}

        status, payload = self.request(
            "POST", "/api/decision", {"directory_id": by_path[str(keep)]["directory_id"], "action": "keep"}
        )
        self.assertEqual(status, 200, payload)
        self.assertIn(str(keep), payload["scan"]["kept"])
        self.assertNotIn(str(keep), [c["path"] for c in payload["scan"]["candidates"]])

        status, payload = self.request(
            "POST",
            "/api/decision",
            {"directory_id": by_path[str(whitelist_this)]["directory_id"], "action": "whitelist"},
        )
        self.assertEqual(status, 200, payload)
        self.assertIn(str(whitelist_this), payload["scan"]["whitelisted"])

        status, whitelist_payload = self.request("GET", "/api/whitelist")
        self.assertEqual(status, 200)
        self.assertIn(str(whitelist_this), whitelist_payload["entries"])

        status, history_payload = self.request("GET", "/api/history")
        self.assertEqual(status, 200)
        record = next(r for r in history_payload["records"] if r["path"] == str(keep))
        self.assertEqual(record["last_decision"], "kept")
        self.assertEqual(record["source"]["confidence"], "unknown")
        self.assertIn("is_deletable_source", record)
        self.assertEqual(record["is_known_source"], False)

    def test_annotation_updates_history_and_notes(self) -> None:
        target = self.mkdir("GuiNote")
        scan = self.scan()
        directory_id = scan["candidates"][0]["directory_id"]
        status, payload = self.annotate(directory_id, confidence="medium", notes="人工备注")
        self.assertEqual(status, 200, payload)
        status, history_payload = self.request("GET", "/api/history")
        record = next(r for r in history_payload["records"] if r["path"] == str(target))
        self.assertEqual(record["source"]["source"], "示例来源")
        self.assertEqual(record["source"]["confidence"], "medium")
        self.assertEqual(record["source"]["kind"], "manual")
        self.assertEqual(record["notes"], "人工备注")

        # Remove notes by sending an empty string.
        status, payload = self.request(
            "POST",
            "/api/annotate",
            {
                "directory_id": directory_id,
                "source": "示例来源",
                "confidence": "medium",
                "evidence": "",
                "notes": "",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["record"]["notes"], "")

    def test_race_nonempty_returns_conflict(self) -> None:
        target = self.mkdir("GuiRace")
        scan = self.scan()
        candidate = scan["candidates"][0]
        self.assertEqual(self.annotate(candidate["directory_id"])[0], 200)
        (target / "arrived.txt").write_text("late", encoding="utf-8")
        status, payload = self.request(
            "POST", "/api/delete", {"directory_id": candidate["directory_id"], "confirm": True}
        )
        self.assertEqual(status, 409)
        self.assertTrue(target.exists())
        self.assertIn("未删除", payload["error"])

    def test_whitelist_crud(self) -> None:
        status, payload = self.request("POST", "/api/whitelist/add", {"value": r"D:\ExampleCache"})
        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["added"])
        self.assertIn(r"D:\ExampleCache", payload["entries"])
        status, payload = self.request("POST", "/api/whitelist/add", {"value": r"D:\ExampleCache"})
        self.assertFalse(payload["added"])
        status, payload = self.request("POST", "/api/whitelist/remove", {"value": r"D:\ExampleCache"})
        self.assertTrue(payload["removed"])
        self.assertNotIn(r"D:\ExampleCache", payload["entries"])


class GuiAdminGateTests(unittest.TestCase):
    def test_scan_requires_admin_outside_sandbox(self) -> None:
        import emptydirs.gui as gui_module

        with tempfile.TemporaryDirectory(prefix="edt-gui-admin-", ignore_cleanup_errors=True) as td:
            base = Path(td)
            root = base / "root"
            root.mkdir()
            config = AppConfig(
                repo_root=base,
                config_path=base / "config.json",
                db_path=base / "history.db",
                whitelist_path=base / "whitelist.txt",
                log_dir=base / "logs",
            )
            original = gui_module.is_admin
            gui_module.is_admin = lambda: False
            server = None
            thread = None
            try:
                server = create_gui_server(
                    config,
                    roots_override=[str(root)],
                    sandbox=False,
                    port=0,
                    logger=logging.getLogger("edt-test-gui-admin"),
                    attribution_engine=AttributionEngine(apps=[]),
                )
                thread = threading.Thread(
                    target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
                )
                thread.start()

                def request(method, path, body=None, token=None):
                    conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=15)
                    headers = {}
                    data = None
                    if body is not None:
                        data = json.dumps(body).encode("utf-8")
                        headers["Content-Type"] = "application/json"
                    if token:
                        headers["X-CSRF-Token"] = token
                    try:
                        conn.request(method, path, body=data, headers=headers)
                        response = conn.getresponse()
                        raw = response.read()
                        return response.status, json.loads(raw.decode("utf-8"))
                    finally:
                        conn.close()

                state_status, state = request("GET", "/api/state")
                self.assertEqual(state_status, 200)
                self.assertFalse(state["is_admin"])
                token = state["csrf_token"]
                status, payload = request("POST", "/api/scan", {}, token=token)
                self.assertEqual(status, 403)
                self.assertIn("管理员", payload["error"])
            finally:
                gui_module.is_admin = original
                if thread and thread.is_alive():
                    server.shutdown()
                    thread.join(timeout=5)
                if server:
                    server.server_close()


class PortSelectionTests(unittest.TestCase):
    def _config(self, base: Path, **kwargs) -> AppConfig:
        return AppConfig(
            repo_root=base,
            config_path=base / "config.json",
            db_path=base / "history.db",
            whitelist_path=base / "whitelist.txt",
            log_dir=base / "logs",
            **kwargs,
        )

    def test_candidate_preference_and_public_fallback(self) -> None:
        base = Path(".")
        cfg = self._config(base, server_port=8820, server_port_range=(8820, 8839))
        candidates = _port_candidates(cfg, None)
        self.assertEqual(candidates[:3], [8820, 8821, 8822])
        self.assertEqual(candidates[-1], 8839)
        self.assertEqual(_port_candidates(cfg, 9000), [9000])

        fallback = self._config(base)
        self.assertEqual(_port_candidates(fallback, None), [0])
        fixed_only = self._config(base, server_port=9999)
        self.assertEqual(_port_candidates(fixed_only, None), [9999])

    def test_explicit_invalid_port_is_rejected(self) -> None:
        cfg = self._config(Path("."))
        with self.assertRaises(PortAllocationError):
            _port_candidates(cfg, 70000)

    def test_load_config_reads_server_mapping(self) -> None:
        with tempfile.TemporaryDirectory(prefix="edt-cfg-", ignore_cleanup_errors=True) as td:
            path = Path(td) / "config.json"
            path.write_text(
                json.dumps({"server": {"port": 8820, "port_range": [8820, 8839]}}),
                encoding="utf-8",
            )
            cfg = load_config(str(path))
            self.assertEqual(cfg.server_port, 8820)
            self.assertEqual(cfg.server_port_range, (8820, 8839))
            path.write_text(
                json.dumps({"server": {"port": 9999, "port_range": [8820, 8839]}}),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                load_config(str(path))

    def test_busy_preferred_port_falls_to_next_in_range(self) -> None:
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            blocker.bind(("127.0.0.1", 0))
            blocker.listen(1)
            blocked_port = blocker.getsockname()[1]
            with tempfile.TemporaryDirectory(prefix="edt-port-", ignore_cleanup_errors=True) as td:
                base = Path(td)
                root = base / "root"
                root.mkdir()
                hi = min(blocked_port + 19, 65535)
                cfg = self._config(
                    base, server_port=blocked_port, server_port_range=(blocked_port, hi)
                )
                server = create_gui_server(
                    cfg,
                    roots_override=[str(root)],
                    sandbox=True,
                    port=None,
                    logger=logging.getLogger("edt-test-port"),
                    attribution_engine=AttributionEngine(apps=[]),
                )
                try:
                    self.assertNotEqual(server.server_port, blocked_port)
                    self.assertGreaterEqual(server.server_port, blocked_port)
                    self.assertLessEqual(server.server_port, hi)
                    # A failed bind on the preferred port must not have closed
                    # the shared history connection used by the fallback server.
                    self.assertEqual(server.context.history.list_directories(), [])
                finally:
                    server.server_close()
        finally:
            blocker.close()

    def test_exhausted_range_stops_instead_of_using_other_ports(self) -> None:
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            blocker.bind(("127.0.0.1", 0))
            blocker.listen(1)
            blocked_port = blocker.getsockname()[1]
            with tempfile.TemporaryDirectory(prefix="edt-port-", ignore_cleanup_errors=True) as td:
                base = Path(td)
                root = base / "root"
                root.mkdir()
                cfg = self._config(
                    base, server_port=blocked_port, server_port_range=(blocked_port, blocked_port)
                )
                with self.assertRaises(PortAllocationError):
                    create_gui_server(
                        cfg,
                        roots_override=[str(root)],
                        sandbox=True,
                        port=None,
                        logger=logging.getLogger("edt-test-port"),
                        attribution_engine=AttributionEngine(apps=[]),
                    )
        finally:
            blocker.close()


if __name__ == "__main__":
    unittest.main()
