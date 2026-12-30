"""Unit and integration tests for the empty-directory audit tool.

Tests use only temporary directories. They never target real drive-root
directories for deletion.
"""

from __future__ import annotations

import ctypes
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = REPO_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

from emptydirs.attribution import AttributionEngine  # noqa: E402
from emptydirs.config import AppConfig  # noqa: E402
from emptydirs.history import History  # noqa: E402
from emptydirs.reviewer import review_candidates  # noqa: E402
from emptydirs.scanner import ScanOptions, Scanner  # noqa: E402
from emptydirs.whitelist import Whitelist  # noqa: E402
from emptydirs.winfs import is_admin  # noqa: E402


FILE_ATTRIBUTE_HIDDEN = 0x2
FILE_ATTRIBUTE_SYSTEM = 0x4
FILE_ATTRIBUTE_DIRECTORY = 0x10


def set_attributes(path: Path, extra: int) -> None:
    attrs = FILE_ATTRIBUTE_DIRECTORY | extra
    if not ctypes.windll.kernel32.SetFileAttributesW(str(path), attrs):
        raise OSError(f"SetFileAttributesW failed for {path}: {ctypes.get_last_error()}")


def reset_attributes(path: Path) -> None:
    if path.exists():
        ctypes.windll.kernel32.SetFileAttributesW(str(path), FILE_ATTRIBUTE_DIRECTORY)


def make_junction(link: Path, target: Path) -> bool:
    result = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)],
        capture_output=True,
        text=True,
    )
    return result.returncode == 0


class ToolTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="edt-test-", ignore_cleanup_errors=True)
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
        self.whitelist = Whitelist(self.whitelist_path)
        self.history = History(self.db_path)
        self.engine = AttributionEngine(apps=[])
        self._ads: list[tuple[Path, str]] = []
        self._reset_attrs: list[Path] = []
        self._junctions: list[Path] = []

    def tearDown(self) -> None:
        for path, stream in self._ads:
            try:
                os.remove(f"{path}:{stream}")
            except OSError:
                pass
        for path in self._reset_attrs:
            reset_attributes(path)
        for link in self._junctions:
            try:
                os.rmdir(link)
            except OSError:
                pass
        self.history.close()
        self._td.cleanup()

    def mkdir(self, name: str) -> Path:
        path = self.root / name
        path.mkdir(parents=True, exist_ok=True)
        return path

    def add_ads(self, path: Path, stream: str = "teststream", data: bytes = b"evidence") -> None:
        with open(f"{path}:{stream}", "wb") as handle:
            handle.write(data)
        self._ads.append((path, stream))

    def scan(self, *, reconsider: bool = False, **flags):
        options = ScanOptions(reconsider=reconsider, **flags)
        scanner = Scanner(
            self.history,
            self.config,
            self.whitelist,
            options=options,
            attribution_engine=self.engine,
        )
        return scanner.scan([str(self.root)])

    def candidate_paths(self, result) -> list[str]:
        return [candidate.path for candidate in result.candidates]

    def record(self, path: str):
        return self.history.get_directory_by_path(path)


class ScannerTests(ToolTestCase):
    def test_only_immediate_empty_directories_are_candidates(self) -> None:
        empty = self.mkdir("EmptyDir")
        nonempty = self.mkdir("NonEmpty")
        (nonempty / "a.txt").write_text("x", encoding="utf-8")
        (nonempty / "NestedEmpty").mkdir()
        (self.root / "AFile.txt").write_text("x", encoding="utf-8")

        result = self.scan()
        self.assertEqual(self.candidate_paths(result), [str(empty)])
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.scanned_children, 2)
        self.assertEqual(result.errors, [])

    def test_unicode_directory_name_is_supported(self) -> None:
        empty = self.mkdir("测试空目录")
        result = self.scan()
        self.assertEqual(self.candidate_paths(result), [str(empty)])

    def test_hidden_and_system_filters(self) -> None:
        visible = self.mkdir("VisibleEmpty")
        hidden = self.mkdir("HiddenEmpty")
        system = self.mkdir("SystemEmpty")
        both = self.mkdir("BothEmpty")
        set_attributes(hidden, FILE_ATTRIBUTE_HIDDEN)
        set_attributes(system, FILE_ATTRIBUTE_SYSTEM)
        set_attributes(both, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)
        self._reset_attrs.extend([hidden, system, both])

        self.assertEqual(self.candidate_paths(self.scan()), [str(visible)])
        self.assertEqual(
            set(self.candidate_paths(self.scan(include_hidden=True))),
            {str(visible), str(hidden)},
        )
        self.assertEqual(
            set(self.candidate_paths(self.scan(include_system=True))),
            {str(visible), str(system)},
        )
        self.assertEqual(
            set(self.candidate_paths(self.scan(include_hidden=True, include_system=True))),
            {str(visible), str(hidden), str(system), str(both)},
        )

    def test_system_volume_information_is_never_scanned(self) -> None:
        svi = self.mkdir("System Volume Information")
        result = self.scan(include_hidden=True, include_system=True)
        self.assertEqual(result.candidates, [])
        self.assertFalse(self.record(str(svi)))

    def test_whitelist_skips_directory(self) -> None:
        keep = self.mkdir("KeepMe")
        pattern = self.mkdir("TempPattern")
        other = self.mkdir("Other")
        self.whitelist.add(str(keep))
        self.whitelist.add("", raw_value="TempPattern")
        result = self.scan()
        self.assertEqual(self.candidate_paths(result), [str(other)])
        self.assertEqual(result.candidates[0].path, str(other))
        self.assertFalse(self.record(str(keep)))
        self.assertFalse(self.record(str(pattern)))

    def test_ads_is_detected_and_candidate_is_not_deletable(self) -> None:
        ads_dir = self.mkdir("AdsDir")
        self.add_ads(ads_dir, stream="custom-marker", data=b"abc")
        result = self.scan()
        self.assertEqual(self.candidate_paths(result), [str(ads_dir)])
        candidate = result.candidates[0]
        self.assertTrue(candidate.has_ads)
        self.assertEqual(candidate.observation.ads[0]["name"], "custom-marker")
        # Directory has no files/subdirectories; it is still empty by entry count.
        self.assertEqual(list(ads_dir.iterdir()), [])

    def test_junction_is_not_treated_as_empty_directory(self) -> None:
        target = self.base / "target-empty"
        target.mkdir()
        link = self.root / "LinkedEmpty"
        if not make_junction(link, target):
            self.skipTest("mklink /J is unavailable in this environment")
        self._junctions.append(link)
        result = self.scan(include_hidden=True, include_system=True)
        self.assertEqual(result.candidates, [])

    def test_kept_directory_is_not_asked_again_unless_reconsider(self) -> None:
        keep = self.mkdir("KeepMe")
        first = self.scan()
        self.assertEqual(len(first.candidates), 1)
        self.history.record_kept(first.candidates[0].directory_id, scan_id=first.scan_id)

        second = self.scan()
        self.assertEqual(second.candidates, [])
        self.assertEqual(second.kept, [str(keep)])

        third = self.scan(reconsider=True)
        self.assertEqual(self.candidate_paths(third), [str(keep)])
        self.assertEqual(third.candidates[0].event_kind, "still_empty")

    def test_kept_directory_that_disappears_and_reappears_is_asked_again(self) -> None:
        target = self.mkdir("KeptThenGone")
        first = self.scan()
        self.history.record_kept(first.candidates[0].directory_id, scan_id=first.scan_id)
        os.rmdir(target)
        missing = self.scan()
        self.assertEqual(missing.candidates, [])
        self.assertEqual(self.record(str(target))["last_state"], "missing")

        target.mkdir()
        reappeared = self.scan()
        self.assertEqual(self.candidate_paths(reappeared), [str(target)])
        self.assertIn(reappeared.candidates[0].event_kind, {"recreated_empty", "empty_reappeared"})

    def test_nonempty_change_is_reported_and_becoming_empty_again_is_candidate(self) -> None:
        target = self.mkdir("Changing")
        self.assertEqual(len(self.scan().candidates), 1)
        (target / "file.txt").write_text("in use", encoding="utf-8")

        nonempty_scan = self.scan()
        self.assertEqual(nonempty_scan.candidates, [])
        self.assertTrue(any("非空" in alert.message for alert in nonempty_scan.alerts))
        self.assertEqual(self.record(str(target))["last_state"], "nonempty")

        (target / "file.txt").unlink()
        empty_scan = self.scan()
        self.assertEqual(self.candidate_paths(empty_scan), [str(target)])
        self.assertEqual(empty_scan.candidates[0].event_kind, "became_empty")
        self.assertTrue(any("空目录" in alert.message for alert in empty_scan.candidates[0].alerts))

    def test_deleted_then_recreated_empty_is_flagged(self) -> None:
        target = self.mkdir("Recreated")
        first = self.scan()
        candidate = first.candidates[0]
        old_file_id = candidate.observation.file_id
        os.rmdir(target)
        self.history.record_deleted(candidate.directory_id, deleted_file_id=old_file_id, scan_id=first.scan_id)
        missing_scan = self.scan()
        self.assertEqual(missing_scan.candidates, [])
        self.assertEqual(self.record(str(target))["last_state"], "missing")

        target.mkdir()
        recreated = self.scan()
        self.assertEqual(self.candidate_paths(recreated), [str(target)])
        self.assertEqual(recreated.candidates[0].event_kind, "recreated_empty")
        self.assertGreaterEqual(int(self.record(str(target))["recreation_count"]), 1)
        self.assertTrue(any("曾由本工具删除" in alert.message for alert in recreated.candidates[0].alerts))

    def test_deleted_then_recreated_nonempty_is_alert_not_candidate(self) -> None:
        target = self.mkdir("RecreatedNonEmpty")
        first = self.scan()
        candidate = first.candidates[0]
        os.rmdir(target)
        self.history.record_deleted(candidate.directory_id, deleted_file_id=candidate.observation.file_id, scan_id=first.scan_id)
        target.mkdir()
        (target / "in-use.dat").write_text("data", encoding="utf-8")

        result = self.scan()
        self.assertEqual(result.candidates, [])
        self.assertTrue(any("非空" in alert.message and "删除" in alert.message for alert in result.alerts))
        row = self.record(str(target))
        self.assertEqual(row["last_state"], "nonempty")
        self.assertEqual(row["last_decision"], None)
        self.assertGreaterEqual(int(row["deletion_count"]), 1)
        self.assertGreaterEqual(int(row["recreation_count"]), 1)

        # Still non-empty on the next scan: no repeated alert.
        again = self.scan()
        self.assertEqual(again.alerts, [])

        # Emptying it again must surface a fresh candidate.
        (target / "in-use.dat").unlink()
        empty = self.scan()
        self.assertEqual(self.candidate_paths(empty), [str(target)])
        self.assertEqual(empty.candidates[0].event_kind, "became_empty")

    def test_whitelist_removed_makes_directory_candidate_again(self) -> None:
        target = self.mkdir("WhitelistedThenNot")
        first = self.scan()
        self.assertEqual(self.candidate_paths(first), [str(target)])
        self.whitelist.add(str(target))
        self.history.record_whitelisted(first.candidates[0].directory_id, scan_id=first.scan_id)

        second = self.scan()
        self.assertEqual(second.candidates, [])
        self.assertEqual(second.whitelisted, [str(target)])

        self.whitelist.remove(str(target))
        third = self.scan()
        self.assertEqual(self.candidate_paths(third), [str(target)])
        self.assertEqual(third.candidates[0].event_kind, "no_longer_whitelisted")

    def test_inaccessible_path_does_not_count_as_empty(self) -> None:
        # A directory we cannot read is not easy to construct portably; test the
        # lower-level state classification by patching scanner's helper instead.
        from emptydirs import scanner as scanner_module

        target = self.mkdir("PermissionDenied")
        original_has_any = scanner_module.has_any_entry

        def deny(path: str) -> bool:
            if os.path.normcase(path) == os.path.normcase(str(target)):
                raise PermissionError("denied for test")
            return original_has_any(path)

        scanner_module.has_any_entry = deny
        try:
            result = self.scan()
            self.assertNotIn(str(target), self.candidate_paths(result))
            self.assertTrue(any(str(target) in message for message in result.errors))
            self.assertFalse(self.record(str(target)))
        finally:
            scanner_module.has_any_entry = original_has_any


class HistoryTests(ToolTestCase):
    def test_database_persists_records_and_events(self) -> None:
        target = self.mkdir("PersistMe")
        first = self.scan()
        self.history.close()
        reopened = History(self.db_path)
        try:
            row = reopened.get_directory_by_path(str(target))
            self.assertIsNotNone(row)
            self.assertEqual(row["last_state"], "empty")
            events = reopened.recent_events(int(row["id"]))
            self.assertTrue(any(event["kind"] == "discovered_empty" for event in events))
            self.assertIsNotNone(first.scan_id)
        finally:
            reopened.close()
            self.history = History(self.db_path)

    def test_annotation_is_kept_across_scans(self) -> None:
        target = self.mkdir("Annotated")
        self.scan()
        ok = self.history.annotate(
            str(target),
            source="测试程序",
            confidence="high",
            evidence="测试证据",
        )
        self.assertTrue(ok)
        self.assertEqual(self.record(str(target))["attribution_source"], "测试程序")
        self.assertEqual(self.record(str(target))["attribution_kind"], "manual")

        self.scan()
        row = self.record(str(target))
        self.assertEqual(row["attribution_source"], "测试程序")
        self.assertEqual(row["attribution_kind"], "manual")

    def test_annotate_unknown_path_returns_false(self) -> None:
        self.assertFalse(
            self.history.annotate(
                str(self.root / "NeverSeen"),
                source="x",
                confidence="low",
                evidence="",
            )
        )

    def test_known_signature_is_used_for_config_msi(self) -> None:
        target = self.mkdir("Config.Msi")
        result = self.scan(include_hidden=True, include_system=True)
        self.assertIn(str(target), self.candidate_paths(result))
        candidate = next(c for c in result.candidates if c.path == str(target))
        self.assertEqual(candidate.source.kind, "signature")
        self.assertIn("Windows Installer", candidate.source.source)
        self.assertEqual(candidate.source.confidence, "high")

    def test_known_signature_for_inetpub(self) -> None:
        inetpub = self.mkdir("inetpub")
        result = self.scan()
        by_path = {candidate.path: candidate for candidate in result.candidates}
        self.assertEqual(by_path[str(inetpub)].source.kind, "signature")
        self.assertEqual(by_path[str(inetpub)].source.confidence, "high")


class WhitelistTests(ToolTestCase):
    def test_add_list_remove_and_matching(self) -> None:
        wl = Whitelist(self.whitelist_path)
        path = str(self.root / "Cache")
        self.assertTrue(wl.add(path))
        self.assertFalse(wl.add(path))
        self.assertEqual(wl.entries(), [path])
        self.assertTrue(wl.matches(str(self.root / "Cache")))
        self.assertFalse(wl.matches(str(self.root / "Other")))

        self.assertTrue(wl.add("", raw_value=r"D:\Protected"))
        self.assertTrue(wl.matches(r"D:\Protected\child"))
        self.assertTrue(wl.add("", raw_value="*\\Cache"))
        self.assertTrue(wl.matches(r"E:\Somewhere\Cache"))
        self.assertTrue(wl.remove("Cache") is False)  # exact raw entry differs
        self.assertTrue(wl.remove(r"D:\Protected"))
        self.assertFalse(wl.matches(r"D:\Protected\child"))


class ReviewerTests(ToolTestCase):
    def _mark_known(self, result, *, confidence: str = "high", index: int = 0) -> None:
        candidate = result.candidates[index]
        ok = self.history.annotate(
            candidate.path,
            source="示例程序",
            confidence=confidence,
            evidence="测试用来源笔记",
        )
        self.assertTrue(ok)

    def _review(self, result, answers: list[str]):
        iterator = iter(answers)

        def input_func(prompt: str) -> str:
            return next(iterator)

        output = io.StringIO()
        outcome = review_candidates(
            self.history,
            result.candidates,
            roots=result.roots,
            whitelist=self.whitelist,
            scan_id=result.scan_id,
            options=ScanOptions(),
            input_func=input_func,
            output=output,
        )
        return outcome, output.getvalue()

    def test_empty_answer_defaults_to_keep(self) -> None:
        target = self.mkdir("DefaultKeep")
        result = self.scan()
        outcome, text = self._review(result, ["\n"])
        self.assertTrue(target.exists())
        self.assertEqual(outcome.kept, [str(target)])
        self.assertEqual(outcome.deleted, [])
        self.assertEqual(self.record(str(target))["last_decision"], "kept")
        self.assertIn("已保留", text)

    def test_explicit_yes_deletes_non_recursively(self) -> None:
        target = self.mkdir("YesDelete")
        result = self.scan()
        self._mark_known(result)
        outcome, _ = self._review(result, ["y\n"])
        self.assertFalse(target.exists())
        self.assertEqual(outcome.deleted, [str(target)])
        row = self.record(str(target))
        self.assertEqual(row["last_state"], "missing")
        self.assertEqual(row["last_decision"], "deleted")
        self.assertEqual(int(row["deletion_count"]), 1)
        self.assertTrue(any(e["kind"] == "deleted" for e in self.history.recent_events(int(row["id"]))))

    def test_invalid_input_does_not_delete(self) -> None:
        target = self.mkdir("InvalidInput")
        result = self.scan()
        outcome, text = self._review(result, ["delete\n", "\n"])
        self.assertTrue(target.exists())
        self.assertEqual(outcome.kept, [str(target)])
        self.assertIn("输入无效", text)

    def test_unknown_source_blocks_deletion(self) -> None:
        target = self.mkdir("UnknownSource")
        result = self.scan()
        outcome, text = self._review(result, ["y\n", "n\n"])
        self.assertTrue(target.exists())
        self.assertEqual(outcome.deleted, [])
        self.assertEqual(outcome.kept, [str(target)])
        self.assertIn("来源未确认", text)
        self.assertEqual(self.record(str(target))["deletion_count"], 0)

    def test_low_confidence_source_blocks_deletion(self) -> None:
        target = self.mkdir("LowConfidence")
        result = self.scan()
        self._mark_known(result, confidence="low")
        outcome, text = self._review(result, ["y\n", "n\n"])
        self.assertTrue(target.exists())
        self.assertEqual(outcome.deleted, [])
        self.assertIn("置信度不足", text)

    def test_ads_candidate_cannot_be_deleted_with_y(self) -> None:
        target = self.mkdir("AdsProtected")
        self.add_ads(target, stream="token", data=b"secret")
        result = self.scan()
        self.assertTrue(result.candidates[0].has_ads)
        self._mark_known(result)
        outcome, text = self._review(result, ["y\n", "w\n"])
        self.assertTrue(target.exists())
        self.assertEqual(outcome.deleted, [])
        self.assertEqual(outcome.whitelisted, [str(target)])
        self.assertIn("ADS", text)
        self.assertIn(str(target), self.whitelist.entries())

    def test_race_nonempty_aborts_deletion(self) -> None:
        target = self.mkdir("RaceNonEmpty")
        result = self.scan()
        self._mark_known(result)
        (target / "appeared.txt").write_text("late", encoding="utf-8")
        outcome, text = self._review(result, ["y\n"])
        self.assertTrue(target.exists())
        self.assertEqual(outcome.deleted, [])
        self.assertEqual(outcome.skipped, [str(target)])
        self.assertIn("未删除", text)
        events = self.history.recent_events(int(self.record(str(target))["id"]))
        self.assertTrue(any(event["kind"] == "delete_failed" for event in events))

    def test_quit_does_not_delete_remaining_candidates(self) -> None:
        first = self.mkdir("QuitFirst")
        second = self.mkdir("QuitSecond")
        result = self.scan()
        outcome, _ = self._review(result, ["q\n"])
        self.assertTrue(first.exists())
        self.assertTrue(second.exists())
        self.assertTrue(outcome.quit)
        self.assertEqual(outcome.deleted, [])

    def test_whitelist_choice_persists_to_file_and_db(self) -> None:
        target = self.mkdir("WhitelistChoice")
        result = self.scan()
        outcome, _ = self._review(result, ["w\n"])
        self.assertTrue(target.exists())
        self.assertEqual(outcome.whitelisted, [str(target)])
        self.assertIn(str(target), self.whitelist.entries())
        self.assertEqual(self.record(str(target))["last_decision"], "whitelisted")


class CliTests(unittest.TestCase):
    def test_scan_requires_admin(self) -> None:
        from emptydirs import cli as cli_module

        with tempfile.TemporaryDirectory(prefix="edt-admin-", ignore_cleanup_errors=True) as td:
            original = cli_module.is_admin
            cli_module.is_admin = lambda: False
            try:
                captured_err = io.StringIO()
                with contextlib.redirect_stderr(captured_err), contextlib.redirect_stdout(io.StringIO()):
                    rc = cli_module.main(
                        ["--db", str(Path(td) / "history.db"), "scan", "--path", td]
                    )
                self.assertEqual(rc, 2)
                self.assertIn("管理员", captured_err.getvalue())
            finally:
                cli_module.is_admin = original

    def test_scan_json_and_review_refuses_non_tty(self) -> None:
        if not is_admin():
            self.skipTest("scan requires administrator privileges")
        with tempfile.TemporaryDirectory(prefix="edt-cli-", ignore_cleanup_errors=True) as td:
            base = Path(td)
            root = base / "root"
            root.mkdir()
            empty = root / "EmptyCliDir"
            empty.mkdir()
            db_path = base / "history.db"
            script = REPO_ROOT / "scripts" / "empty_dirs.py"
            command = [
                sys.executable,
                str(script),
                "--db",
                str(db_path),
                "scan",
                "--path",
                str(root),
                "--json",
            ]
            proc = subprocess.run(command, capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["summary"]["candidates"], 1)
            self.assertEqual(payload["candidates"][0]["path"], str(empty))

            # Piped/redirected "y" must never be treated as confirmation.
            proc2 = subprocess.run(
                [sys.executable, str(script), "--db", str(db_path), "scan", "--path", str(root), "--review"],
                input="y\n",
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            self.assertTrue(empty.exists())
            self.assertIn("需要真实终端", proc2.stdout)

            # history --json + annotate provide the manual-source workflow.
            hist = subprocess.run(
                [sys.executable, str(script), "--db", str(db_path), "history", "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(hist.returncode, 0, hist.stderr)
            history_payload = json.loads(hist.stdout)
            self.assertEqual(history_payload["count"], 1)
            self.assertEqual(history_payload["records"][0]["path"], str(empty))

            annot = subprocess.run(
                [
                    sys.executable,
                    str(script),
                    "--db",
                    str(db_path),
                    "annotate",
                    str(empty),
                    "--source",
                    "测试程序",
                    "--confidence",
                    "high",
                    "--evidence",
                    "测试证据",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(annot.returncode, 0, annot.stderr)
            hist2 = subprocess.run(
                [sys.executable, str(script), "--db", str(db_path), "history", "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            record = json.loads(hist2.stdout)["records"][0]
            self.assertEqual(record["attribution_source"], "测试程序")
            self.assertEqual(record["attribution_kind"], "manual")

    def test_whitelist_cli_uses_configured_file(self) -> None:
        with tempfile.TemporaryDirectory(prefix="edt-cli-wl-", ignore_cleanup_errors=True) as td:
            base = Path(td)
            whitelist_path = base / "wl.txt"
            cfg_path = base / "config.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "database": str(base / "history.db"),
                        "whitelist": str(whitelist_path),
                        "log_dir": str(base / "logs"),
                    }
                ),
                encoding="utf-8",
            )
            script = REPO_ROOT / "scripts" / "empty_dirs.py"
            for args in (["add", "D:\\Example"], ["list"], ["remove", "D:\\Example"]):
                proc = subprocess.run(
                    [sys.executable, str(script), "--config", str(cfg_path), "whitelist", *args],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(whitelist_path.read_text(encoding="utf-8").strip(), "")


if __name__ == "__main__":
    unittest.main()
