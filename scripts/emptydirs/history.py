"""SQLite history for empty-directory candidates, decisions and alerts.

The database is intentionally append-friendly: directory rows keep the current
state, observations keep per-scan snapshots, and events keep user decisions and
state changes (including deletion/recreation).
"""

from __future__ import annotations

import os
import sqlite3
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .attribution import (
    Attribution,
    AttributionEngine,
)
from .models import Alert, DirectoryUpdate
from .util import is_under_root, json_dumps, normalize_path, parse_json, path_key, utc_now_iso
from .winfs import DirectoryObservation, VolumeInfo


SCHEMA_VERSION = 1


def _iso_now() -> str:
    return utc_now_iso()


def _ads_key(ads: Iterable[Dict[str, Any]]) -> Tuple[Tuple[str, int], ...]:
    return tuple(sorted((str(item.get("name", "")).casefold(), int(item.get("size", 0))) for item in ads))


def _ads_json(ads: Iterable[Dict[str, Any]]) -> str:
    return json_dumps(list(ads))


class History:
    def __init__(self, db_path: os.PathLike | str):
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            parent = os.path.dirname(os.path.abspath(self.db_path))
            os.makedirs(parent, exist_ok=True)
        # The GUI uses a single-threaded HTTP server but may be started from a
        # different thread than the test harness; one connection is still used
        # exclusively by one request at a time.
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self._initialize()

    def close(self) -> None:
        try:
            self.conn.close()
        except Exception:
            pass

    def __enter__(self) -> "History":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _initialize(self) -> None:
        with self.conn:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    tool_version TEXT,
                    roots_json TEXT,
                    options_json TEXT,
                    candidates_count INTEGER NOT NULL DEFAULT 0,
                    alerts_count INTEGER NOT NULL DEFAULT 0,
                    kept_count INTEGER NOT NULL DEFAULT 0,
                    whitelisted_count INTEGER NOT NULL DEFAULT 0,
                    deleted_count INTEGER NOT NULL DEFAULT 0,
                    errors_count INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS directories (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    path TEXT NOT NULL,
                    path_key TEXT NOT NULL UNIQUE,
                    volume_guid TEXT,
                    volume_label TEXT,
                    volume_serial TEXT,
                    first_seen_at TEXT NOT NULL,
                    first_seen_scan_id INTEGER,
                    first_creation_epoch REAL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    last_checked_at TEXT,
                    last_checked_scan_id INTEGER,
                    last_state TEXT,
                    last_file_id TEXT,
                    last_creation_epoch REAL,
                    last_write_epoch REAL,
                    last_owner TEXT,
                    last_owner_sid TEXT,
                    last_attrs INTEGER,
                    last_ads_json TEXT NOT NULL DEFAULT '[]',
                    last_decision TEXT,
                    last_decision_at TEXT,
                    last_deleted_at TEXT,
                    last_deleted_file_id TEXT,
                    deletion_count INTEGER NOT NULL DEFAULT 0,
                    recreation_count INTEGER NOT NULL DEFAULT 0,
                    ever_empty INTEGER NOT NULL DEFAULT 1,
                    attribution_source TEXT,
                    attribution_confidence TEXT NOT NULL DEFAULT 'unknown',
                    attribution_evidence TEXT,
                    attribution_kind TEXT NOT NULL DEFAULT 'unknown',
                    attribution_updated_at TEXT,
                    notes TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_directories_last_state
                    ON directories(last_state);
                CREATE INDEX IF NOT EXISTS idx_directories_last_decision
                    ON directories(last_decision);

                CREATE TABLE IF NOT EXISTS observations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    directory_id INTEGER NOT NULL REFERENCES directories(id) ON DELETE CASCADE,
                    scan_id INTEGER REFERENCES scans(id) ON DELETE SET NULL,
                    observed_at TEXT NOT NULL,
                    state TEXT NOT NULL,
                    file_id TEXT,
                    creation_epoch REAL,
                    last_write_epoch REAL,
                    owner TEXT,
                    owner_sid TEXT,
                    attrs INTEGER,
                    ads_json TEXT NOT NULL DEFAULT '[]',
                    error TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_observations_directory
                    ON observations(directory_id, observed_at);

                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    directory_id INTEGER NOT NULL REFERENCES directories(id) ON DELETE CASCADE,
                    scan_id INTEGER REFERENCES scans(id) ON DELETE SET NULL,
                    at TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'info',
                    message TEXT NOT NULL,
                    details_json TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_events_directory
                    ON events(directory_id, at);
                """
            )
            version = self.conn.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                self.conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            elif version > SCHEMA_VERSION:
                raise RuntimeError(
                    f"数据库 schema 版本 {version} 高于本工具支持的 {SCHEMA_VERSION}；请升级工具。"
                )

    # ------------------------------------------------------------------ scans
    def create_scan(self, roots: Sequence[str], options: Dict[str, Any], tool_version: str) -> int:
        with self.conn:
            cur = self.conn.execute(
                "INSERT INTO scans(started_at, tool_version, roots_json, options_json) VALUES (?, ?, ?, ?)",
                (_iso_now(), tool_version, json_dumps(list(roots)), json_dumps(options)),
            )
            return int(cur.lastrowid)

    def finish_scan(
        self,
        scan_id: int,
        *,
        candidates_count: int,
        alerts_count: int,
        kept_count: int = 0,
        whitelisted_count: int = 0,
        deleted_count: int = 0,
        errors_count: int = 0,
    ) -> None:
        with self.conn:
            self.conn.execute(
                """
                UPDATE scans SET finished_at=?, candidates_count=?, alerts_count=?,
                    kept_count=?, whitelisted_count=?, deleted_count=?, errors_count=?
                WHERE id=?
                """,
                (
                    _iso_now(),
                    candidates_count,
                    alerts_count,
                    kept_count,
                    whitelisted_count,
                    deleted_count,
                    errors_count,
                    scan_id,
                ),
            )

    def add_scan_outcomes(
        self,
        scan_id: int,
        *,
        kept: int = 0,
        whitelisted: int = 0,
        deleted: int = 0,
    ) -> None:
        with self.conn:
            self.conn.execute(
                """
                UPDATE scans SET kept_count=kept_count+?,
                    whitelisted_count=whitelisted_count+?,
                    deleted_count=deleted_count+?
                WHERE id=?
                """,
                (kept, whitelisted, deleted, scan_id),
            )

    # ------------------------------------------------------------- directories
    def get_directory_by_path(self, path: str) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM directories WHERE path_key = ?", (path_key(path),)
        ).fetchone()

    def get_directory(self, directory_id: int) -> Optional[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM directories WHERE id = ?", (directory_id,)).fetchone()

    def list_directories(self, roots: Optional[Sequence[str]] = None) -> List[sqlite3.Row]:
        rows = self.conn.execute("SELECT * FROM directories ORDER BY path_key").fetchall()
        if not roots:
            return rows
        return [row for row in rows if any(is_under_root(str(row["path"]), root) for root in roots)]

    def _auto_attribution(
        self,
        directory_name: str,
        obs: DirectoryObservation,
        engine: Optional[AttributionEngine],
    ) -> Attribution:
        if engine is not None:
            return engine.attribute(directory_name, obs)
        return Attribution("未确定", "unknown", "自动归因引擎不可用。", "unknown")

    def apply_observation(
        self,
        *,
        path: str,
        obs: DirectoryObservation,
        scan_id: int,
        volume: Optional[VolumeInfo] = None,
        is_whitelisted: bool = False,
        reconsider: bool = False,
        now: Optional[str] = None,
        attribution_engine: Optional[AttributionEngine] = None,
        create_if_missing: bool = True,
    ) -> Optional[DirectoryUpdate]:
        """Record one observation and its transition.

        Returns a DirectoryUpdate. For history-only paths that are not allowed
        to become candidates, callers still receive the update but should
        filter review candidates by current scope rules.
        """
        display_path = normalize_path(path)
        key = path_key(display_path)
        now = now or _iso_now()
        row = self.get_directory_by_path(display_path)
        created_new = False
        if row is None:
            if not create_if_missing:
                return None
            attr = self._auto_attribution(os.path.basename(display_path), obs, attribution_engine)
            with self.conn:
                cur = self.conn.execute(
                    """
                    INSERT INTO directories(
                        path, path_key, volume_guid, volume_label, volume_serial,
                        first_seen_at, first_seen_scan_id, first_creation_epoch,
                        created_at, updated_at, last_checked_at, last_checked_scan_id,
                        last_state, last_file_id, last_creation_epoch, last_write_epoch,
                        last_owner, last_owner_sid, last_attrs, last_ads_json,
                        last_decision, last_decision_at, attribution_source,
                        attribution_confidence, attribution_evidence, attribution_kind,
                        attribution_updated_at, ever_empty
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL, NULL, NULL, '[]', NULL, NULL, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        display_path,
                        key,
                        volume.guid if volume else None,
                        volume.label if volume else None,
                        volume.serial if volume else None,
                        now,
                        scan_id,
                        obs.creation_epoch,
                        now,
                        now,
                        now,
                        scan_id,
                        attr.source,
                        attr.confidence,
                        attr.evidence,
                        attr.kind,
                        now,
                        1 if obs.is_empty else 0,
                    ),
                )
                directory_id = int(cur.lastrowid)
            row = self.get_directory(directory_id)
            created_new = True
        if row is None:
            return None
        directory_id = int(row["id"])
        prev_state = row["last_state"]
        prev_decision = row["last_decision"]
        prev_file_id = row["last_file_id"]
        prev_ads = parse_json(row["last_ads_json"], [])
        prev_decision_at = row["last_decision_at"]
        file_changed = bool(prev_file_id and obs.file_id and prev_file_id != obs.file_id)
        deletion_id_matches = bool(
            prev_decision == "deleted"
            and row["last_deleted_file_id"]
            and obs.file_id
            and row["last_deleted_file_id"] == obs.file_id
        )
        recreation_count = int(row["recreation_count"] or 0)

        alerts: List[Alert] = []
        event_rows: List[Tuple[str, str, str]] = []
        candidate = False
        kind = "unchanged"
        new_decision: Optional[str] = prev_decision
        new_decision_at = prev_decision_at

        def add_alert(severity: str, message: str) -> None:
            alerts.append(Alert(severity=severity, message=message))

        def add_event(event_kind: str, severity: str, message: str) -> None:
            event_rows.append((event_kind, severity, message))

        if obs.state == "empty":
            if created_new:
                add_event("discovered_empty", "info", "首次发现空目录候选。")
            if is_whitelisted:
                if prev_decision == "deleted":
                    kind = "recreated_empty_whitelisted"
                    recreation_count += 1
                    add_alert("info", "白名单中的目录曾在删除后重建；当前仍为空，不提供删除。")
                    add_event(kind, "notice", "白名单目录在删除后重建（当前为空）。")
                elif prev_state == "empty" and file_changed:
                    kind = "recreated_empty_whitelisted"
                    recreation_count += 1
                    add_event(kind, "notice", "白名单目录的 File ID 变化，疑似同名重建。")
                else:
                    kind = "whitelisted_empty"
                new_decision = "whitelisted"
            elif prev_decision == "deleted":
                kind = "recreated_empty"
                candidate = True
                recreation_count += 1
                new_decision = None
                detail = "（File ID 已变化）" if (prev_file_id and obs.file_id and file_changed) else ""
                add_alert("warning", f"曾由本工具删除的目录又出现了，当前仍为空 {detail}。")
                add_event(kind, "warning", f"删除后同名目录重建为空目录 {detail}。")
            elif prev_state == "nonempty":
                kind = "became_empty"
                candidate = True
                new_decision = None
                add_alert("warning", "此前不是空目录，现在变成了空目录；请确认是否确为无用。")
                add_event(kind, "warning", "目录由非空变为空。")
            elif file_changed and prev_state in {
                "empty",
                "missing",
                "inaccessible",
                "reparse",
                "not_directory",
            }:
                kind = "recreated_empty"
                candidate = True
                recreation_count += 1
                new_decision = None
                add_alert("warning", "同名目录的 File ID 与历史记录不同，疑似删除后被重建。")
                add_event(kind, "warning", "同名目录 File ID 变化，疑似重建。")
            elif prev_decision == "kept" and prev_state == "empty":
                if reconsider:
                    kind = "still_empty"
                    candidate = True
                    new_decision = "kept"
                else:
                    kind = "kept_empty"
                    new_decision = "kept"
            elif prev_decision == "whitelisted":
                kind = "no_longer_whitelisted"
                candidate = True
                new_decision = None
                add_alert("info", "该目录已不在白名单中，当前仍为空，已重新列为候选。")
            elif prev_state in {"missing", "inaccessible", "reparse", "not_directory"}:
                kind = "empty_reappeared"
                candidate = True
                new_decision = None
                add_alert("warning", "历史目录重新出现，且当前为空。")
            else:
                kind = "new_empty" if created_new else "still_empty"
                candidate = True
                new_decision = None

            # ADS is additional data; the tool never removes such a directory.
            if obs.ads:
                prev_ads_key = _ads_key(prev_ads)
                new_ads_key = _ads_key(obs.ads)
                if created_new:
                    add_event("ads_detected", "notice", f"发现 {len(obs.ads)} 个额外数据流（ADS）。")
                elif prev_ads_key != new_ads_key:
                    add_alert(
                        "warning",
                        f"检测到额外数据流变化（当前 {len(obs.ads)} 个）；本工具不会删除含 ADS 的目录。",
                    )
                    add_event("ads_changed", "warning", "额外数据流发生变化。")

        elif obs.state == "nonempty":
            candidate = False
            if is_whitelisted:
                new_decision = "whitelisted"
                if prev_decision == "deleted":
                    kind = "recreated_nonempty"
                    recreation_count += 1
                    add_event(kind, "notice", "白名单目录在删除后重建，当前非空。")
                else:
                    kind = "nonempty"
            elif prev_decision == "deleted":
                kind = "recreated_nonempty"
                recreation_count += 1
                new_decision = None
                id_note = "（File ID 已变化）" if file_changed else (
                    "（File ID 未变，可能此前删除未生效或被恢复）" if deletion_id_matches else ""
                )
                add_alert("alert", f"曾由本工具删除的目录重新出现，并且现在非空 {id_note}。请勿再次删除，建议加入白名单。")
                add_event(kind, "alert", f"删除后目录重新出现且非空 {id_note}。")
            elif prev_state == "empty":
                kind = "became_nonempty"
                new_decision = None
                add_alert("warning", "此前为空的目录现在非空，可能正在被程序使用；建议加入白名单。")
                add_event(kind, "warning", "目录由空变为非空。")
            elif prev_state in {"missing", "inaccessible", "reparse", "not_directory"}:
                kind = "appeared_nonempty"
                new_decision = None
                add_alert("warning", "历史目录重新出现，且当前非空；这可能说明它确实被使用。")
                add_event(kind, "warning", "历史目录重新出现且非空。")
            elif prev_state == "nonempty":
                kind = "nonempty"
                new_decision = None
            else:
                kind = "appeared_nonempty"
                new_decision = None
                add_alert("warning", "目录出现且非空。")
                add_event(kind, "warning", "目录出现且非空。")

        elif obs.state == "missing":
            candidate = False
            if prev_state == "missing":
                kind = "missing"
                new_decision = "whitelisted" if is_whitelisted else prev_decision
            elif prev_decision == "deleted" and prev_state == "empty":
                kind = "missing_after_delete"
                new_decision = "deleted"
            else:
                kind = "missing"
                new_decision = "whitelisted" if is_whitelisted else prev_decision
                if prev_state in {"empty", "nonempty"} and not is_whitelisted:
                    add_alert("info", "历史目录当前不存在；已保留在历史中。")
                    add_event(kind, "info", "历史目录当前不存在。")

        elif obs.state == "inaccessible":
            candidate = False
            kind = "inaccessible"
            new_decision = "whitelisted" if is_whitelisted else prev_decision
            if prev_state != "inaccessible" and not is_whitelisted:
                add_alert("warning", "目录无法读取（权限或占用）；不能判断它是否为空。")
                add_event(kind, "warning", f"无法读取目录：{obs.error or '未知错误'}")

        elif obs.state == "reparse":
            candidate = False
            kind = "reparse"
            new_decision = "whitelisted" if is_whitelisted else prev_decision
            if prev_state != "reparse" and not is_whitelisted:
                add_alert("warning", "该路径现在是重解析点（符号链接/目录联接/挂载点），不当作空目录处理。")
                add_event(kind, "warning", "路径是重解析点。")

        elif obs.state == "not_directory":
            candidate = False
            kind = "not_directory"
            new_decision = prev_decision
            if prev_state not in {"not_directory", None}:
                add_alert("warning", "历史路径现在不是目录（可能被文件占用或替换）。")
                add_event(kind, "warning", "历史路径现在是文件，不再是目录。")
        else:
            candidate = False
            kind = f"unknown_{obs.state}"
            add_event(kind, "warning", f"未知状态：{obs.state}")

        # Normalize decision timestamp changes.
        if new_decision != prev_decision:
            new_decision_at = now if new_decision is not None else None
        elif new_decision is not None:
            new_decision_at = prev_decision_at or now
        else:
            new_decision_at = None

        # Attribution: keep manual annotations; refresh automatic ones.
        attr_source = row["attribution_source"]
        attr_conf = row["attribution_confidence"]
        attr_evidence = row["attribution_evidence"]
        attr_kind = row["attribution_kind"]
        attr_updated = row["attribution_updated_at"]
        if attr_kind != "manual" and attribution_engine is not None:
            attr = self._auto_attribution(os.path.basename(display_path), obs, attribution_engine)
            attr_source = attr.source
            attr_conf = attr.confidence
            attr_evidence = attr.evidence
            attr_kind = attr.kind
            attr_updated = now
        elif attr_kind is None:
            attr_kind = "unknown"
            attr_conf = attr_conf or "unknown"
        source = Attribution(
            source=attr_source or "未确定",
            confidence=attr_conf or "unknown",
            evidence=attr_evidence or "",
            kind=attr_kind or "unknown",
        )

        # Metadata updates: preserve identity when a path is absent/inaccessible.
        if obs.state in {"empty", "nonempty"}:
            last_file_id = obs.file_id
            last_creation = obs.creation_epoch
            last_write = obs.last_write_epoch
            last_owner = obs.owner
            last_owner_sid = obs.owner_sid
            last_attrs = obs.attrs
        else:
            last_file_id = prev_file_id
            last_creation = row["last_creation_epoch"]
            last_write = row["last_write_epoch"]
            last_owner = row["last_owner"]
            last_owner_sid = row["last_owner_sid"]
            last_attrs = obs.attrs if obs.attrs is not None else row["last_attrs"]
        last_ads_json = _ads_json(obs.ads) if obs.state == "empty" else row["last_ads_json"] or "[]"

        with self.conn:
            self.conn.execute(
                """
                UPDATE directories SET
                    path=?, volume_guid=COALESCE(?, volume_guid),
                    volume_label=COALESCE(?, volume_label),
                    volume_serial=COALESCE(?, volume_serial),
                    first_creation_epoch=COALESCE(first_creation_epoch, ?),
                    updated_at=?, last_checked_at=?, last_checked_scan_id=?,
                    last_state=?, last_file_id=?, last_creation_epoch=?,
                    last_write_epoch=?, last_owner=?, last_owner_sid=?,
                    last_attrs=?, last_ads_json=?, last_decision=?,
                    last_decision_at=?, recreation_count=?,
                    attribution_source=?, attribution_confidence=?,
                    attribution_evidence=?, attribution_kind=?, attribution_updated_at=?,
                    ever_empty=MAX(ever_empty, ?)
                WHERE id=?
                """,
                (
                    display_path,
                    volume.guid if volume else None,
                    volume.label if volume else None,
                    volume.serial if volume else None,
                    obs.creation_epoch,
                    now,
                    now,
                    scan_id,
                    obs.state,
                    last_file_id,
                    last_creation,
                    last_write,
                    last_owner,
                    last_owner_sid,
                    last_attrs,
                    last_ads_json,
                    new_decision,
                    new_decision_at,
                    recreation_count,
                    attr_source,
                    attr_conf,
                    attr_evidence,
                    attr_kind,
                    attr_updated,
                    1 if obs.is_empty else 0,
                    directory_id,
                ),
            )
            self.conn.execute(
                """
                INSERT INTO observations(
                    directory_id, scan_id, observed_at, state, file_id,
                    creation_epoch, last_write_epoch, owner, owner_sid, attrs,
                    ads_json, error
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    directory_id,
                    scan_id,
                    now,
                    obs.state,
                    obs.file_id,
                    obs.creation_epoch,
                    obs.last_write_epoch,
                    obs.owner,
                    obs.owner_sid,
                    obs.attrs,
                    _ads_json(obs.ads),
                    obs.error,
                ),
            )
            for event_kind, severity, message in event_rows:
                self.conn.execute(
                    "INSERT INTO events(directory_id, scan_id, at, kind, severity, message) VALUES (?, ?, ?, ?, ?, ?)",
                    (directory_id, scan_id, now, event_kind, severity, message),
                )

        return DirectoryUpdate(
            directory_id=directory_id,
            path=display_path,
            observation=obs,
            event_kind=kind,
            candidate=candidate,
            alerts=alerts,
            source=source,
            decision=new_decision,
            created_new=created_new,
            previous_state=prev_state,
            previous_decision=prev_decision,
            file_changed=file_changed,
            ads=obs.ads,
        )

    # ---------------------------------------------------------------- decisions
    def _add_event(
        self,
        directory_id: int,
        scan_id: Optional[int],
        kind: str,
        severity: str,
        message: str,
        now: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO events(directory_id, scan_id, at, kind, severity, message, details_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    directory_id,
                    scan_id,
                    now or _iso_now(),
                    kind,
                    severity,
                    message,
                    json_dumps(details) if details else None,
                ),
            )

    def record_kept(self, directory_id: int, scan_id: Optional[int] = None) -> None:
        now = _iso_now()
        with self.conn:
            self.conn.execute(
                "UPDATE directories SET last_decision='kept', last_decision_at=?, updated_at=? WHERE id=?",
                (now, now, directory_id),
            )
        self._add_event(directory_id, scan_id, "kept", "info", "用户选择保留（不删除）。", now=now)

    def record_whitelisted(self, directory_id: int, scan_id: Optional[int] = None) -> None:
        now = _iso_now()
        with self.conn:
            self.conn.execute(
                "UPDATE directories SET last_decision='whitelisted', last_decision_at=?, updated_at=? WHERE id=?",
                (now, now, directory_id),
            )
        self._add_event(directory_id, scan_id, "whitelisted", "info", "用户选择加入白名单。", now=now)

    def record_deleted(
        self,
        directory_id: int,
        *,
        deleted_file_id: Optional[str],
        scan_id: Optional[int] = None,
    ) -> None:
        now = _iso_now()
        with self.conn:
            self.conn.execute(
                """
                UPDATE directories SET
                    last_decision='deleted', last_decision_at=?, updated_at=?,
                    last_deleted_at=?, last_deleted_file_id=?,
                    deletion_count=deletion_count+1, last_state='missing',
                    last_checked_at=?
                WHERE id=?
                """,
                (now, now, now, deleted_file_id, now, directory_id),
            )
        self._add_event(
            directory_id,
            scan_id,
            "deleted",
            "notice",
            "用户逐项确认后，目录已通过非递归方式删除。",
            now=now,
            details={"file_id": deleted_file_id or ""},
        )

    def record_delete_failed(self, directory_id: int, scan_id: Optional[int], error: str) -> None:
        self._add_event(
            directory_id,
            scan_id,
            "delete_failed",
            "warning",
            f"删除失败（未重试，未做任何递归删除）：{error}",
        )

    def annotate(
        self,
        path: str,
        *,
        source: str,
        confidence: str,
        evidence: str,
        notes: Optional[str] = None,
    ) -> bool:
        row = self.get_directory_by_path(path)
        if row is None:
            return False
        if confidence not in {"high", "medium", "low", "unknown"}:
            raise ValueError("confidence 必须是 high/medium/low/unknown")
        now = _iso_now()
        with self.conn:
            if notes is None:
                self.conn.execute(
                    """
                    UPDATE directories SET attribution_source=?, attribution_confidence=?,
                        attribution_evidence=?, attribution_kind='manual',
                        attribution_updated_at=?, updated_at=?
                    WHERE id=?
                    """,
                    (source.strip(), confidence, evidence.strip(), now, now, int(row["id"])),
                )
            else:
                self.conn.execute(
                    """
                    UPDATE directories SET attribution_source=?, attribution_confidence=?,
                        attribution_evidence=?, attribution_kind='manual',
                        attribution_updated_at=?, updated_at=?, notes=?
                    WHERE id=?
                    """,
                    (source.strip(), confidence, evidence.strip(), now, now, notes, int(row["id"])),
                )
        self._add_event(
            int(row["id"]),
            None,
            "annotated",
            "info",
            f"人工标注来源：{source}（置信度 {confidence}）。",
            now=now,
        )
        return True

    # ---------------------------------------------------------------- queries
    def recent_events(self, directory_id: Optional[int] = None, limit: int = 20) -> List[sqlite3.Row]:
        if directory_id is not None:
            return self.conn.execute(
                "SELECT * FROM events WHERE directory_id=? ORDER BY id DESC LIMIT ?",
                (directory_id, limit),
            ).fetchall()
        return self.conn.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()

    def event_counts(self, directory_id: int) -> Dict[str, int]:
        rows = self.conn.execute(
            "SELECT kind, COUNT(*) AS n FROM events WHERE directory_id=? GROUP BY kind",
            (directory_id,),
        ).fetchall()
        return {str(row["kind"]): int(row["n"]) for row in rows}
