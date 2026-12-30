"""Checks for the public, harmless demo sandbox."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from emptydirs.attribution import AttributionEngine  # noqa: E402
from emptydirs.demo_sandbox import prepare_demo_environment  # noqa: E402
from emptydirs.history import History  # noqa: E402
from emptydirs.scanner import ScanOptions, Scanner  # noqa: E402
from emptydirs.whitelist import Whitelist  # noqa: E402


class DemoTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="edt-demo-", ignore_cleanup_errors=True)
        self.repo_root = Path(self._td.name)
        self.env = prepare_demo_environment(self.repo_root)
        self.history = History(self.env.db_path)
        self.whitelist = Whitelist(self.env.whitelist_path)

    def tearDown(self) -> None:
        self.history.close()
        self._td.cleanup()

    def _scan(self):
        scanner = Scanner(
            self.history,
            self.env.config,
            self.whitelist,
            options=ScanOptions(),
            attribution_engine=AttributionEngine(apps=[]),
        )
        return scanner.scan(self.env.roots)

    def test_sandbox_is_under_tmp_and_has_expected_fixtures(self) -> None:
        expected_root = (self.repo_root / "tmp").resolve()
        self.assertIn(expected_root, self.env.base.resolve().parents)
        for name in (
            "ExampleCache",
            "DemoLogs",
            "UnresearchedDir",
            "AdsMarked",
            "WhitelistedCache",
            "ReappearedCache",
            "NotEmpty",
            "NestedParent",
            "System Volume Information",
        ):
            self.assertTrue((self.env.root / name).is_dir(), name)
        self.assertTrue((self.env.root / "NotEmpty" / "contains-a-file.txt").is_file())
        self.assertTrue((self.env.root / "NestedParent" / "DeepEmpty").is_dir())

    def test_scan_selects_only_expected_root_candidates(self) -> None:
        result = self._scan()
        by_name = {Path(c.path).name: c for c in result.candidates}
        self.assertEqual(
            set(by_name),
            {"ExampleCache", "DemoLogs", "UnresearchedDir", "AdsMarked", "ReappearedCache"},
        )
        self.assertNotIn("WhitelistedCache", by_name)
        self.assertNotIn("NotEmpty", by_name)
        self.assertNotIn("DeepEmpty", by_name)
        self.assertNotIn("System Volume Information", by_name)

        self.assertEqual(by_name["ExampleCache"].source.confidence, "high")
        self.assertEqual(by_name["DemoLogs"].source.confidence, "medium")
        self.assertEqual(by_name["UnresearchedDir"].source.confidence, "unknown")
        self.assertEqual(by_name["ReappearedCache"].event_kind, "recreated_empty")

    def test_demo_whitelist_is_local_sandbox_file(self) -> None:
        entries = self.whitelist.entries()
        self.assertEqual(len(entries), 1)
        self.assertIn("WhitelistedCache", entries[0])
        self.assertNotIn(str(self.repo_root / "cfg"), entries[0])

    def _write_local_server_config(self, data: dict) -> None:
        cfg_dir = self.repo_root / "cfg"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        (cfg_dir / "config.json").write_text(json.dumps(data), encoding="utf-8")

    def test_demo_without_local_config_uses_public_port_fallback(self) -> None:
        self.assertEqual(self.env.config.server_port, 0)
        self.assertIsNone(self.env.config.server_port_range)

    def test_demo_inherits_local_port_mapping(self) -> None:
        self._write_local_server_config({"server": {"port": 8820, "port_range": [8820, 8839]}})
        env = prepare_demo_environment(self.repo_root)
        self.assertEqual(env.config.server_port, 8820)
        self.assertEqual(env.config.server_port_range, (8820, 8839))
        # The port mapping is machine-wide, but demo data must stay sandboxed.
        self.assertEqual(env.db_path.parent, env.base)
        self.assertEqual(env.whitelist_path.parent, env.base)
        self.assertEqual(env.config.db_path, env.db_path)

    def test_demo_rejects_invalid_local_port_mapping(self) -> None:
        self._write_local_server_config({"server": {"port": 9999, "port_range": [8820, 8839]}})
        with self.assertRaises(ValueError):
            prepare_demo_environment(self.repo_root)


if __name__ == "__main__":
    unittest.main()
