"""Root-directory-only scanner and history reconciliation."""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Set, Tuple

from . import __version__
from .attribution import Attribution, AttributionEngine
from .config import AppConfig
from .history import History
from .models import Alert, Candidate, DirectoryUpdate, ScanResult
from .util import is_direct_child, is_under_root, normalize_path, path_key
from .whitelist import Whitelist
from .winfs import (
    FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_HIDDEN,
    FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_SYSTEM,
    DirectoryObservation,
    VolumeInfo,
    get_drive_roots,
    get_volume_info,
    has_any_entry,
    observe_directory,
)


PROTECTED_NAMES = {"system volume information"}


def is_protected_name(name: str) -> bool:
    """System Volume Information is never touched by this tool."""
    return name.casefold() in PROTECTED_NAMES


@dataclass
class ScanOptions:
    include_hidden: bool = False
    include_system: bool = False
    include_removable: bool = False
    include_network: bool = False
    reconsider: bool = False
    show_protected: bool = False

    def public_dict(self) -> Dict[str, bool]:
        return {
            "include_hidden": self.include_hidden,
            "include_system": self.include_system,
            "include_removable": self.include_removable,
            "include_network": self.include_network,
            "reconsider": self.reconsider,
        }


def resolve_roots(
    config: AppConfig,
    drives: Optional[Sequence[str]] = None,
    paths: Optional[Sequence[str]] = None,
    options: Optional[ScanOptions] = None,
) -> List[str]:
    """Resolve CLI/config roots. Explicit --drive/--path override config drives."""
    options = options or ScanOptions()
    roots: List[str] = []
    if paths:
        roots.extend(normalize_path(item) for item in paths)
    if drives:
        for item in drives:
            raw = item.strip().strip('"')
            if not raw:
                continue
            if len(raw) == 1 and raw.isalpha():
                raw = raw + ":\\"
            elif len(raw) == 2 and raw[1] == ":":
                raw = raw + "\\"
            roots.append(normalize_path(raw))
    if not roots:
        configured = config.drives
        if isinstance(configured, str) and configured.casefold() == "auto":
            roots.extend(
                get_drive_roots(
                    include_removable=options.include_removable or config.include_removable,
                    include_network=options.include_network or config.include_network,
                )
            )
        elif isinstance(configured, list):
            for item in configured:
                roots.append(normalize_path(str(item)))
        elif isinstance(configured, str) and configured.strip():
            roots.append(normalize_path(configured))
        else:
            raise ValueError("没有可扫描的根目录；请检查配置 drives 或使用 --drive/--path。")
    # Deduplicate case-insensitively, preserving order.
    result: List[str] = []
    seen: Set[str] = set()
    for root in roots:
        key = path_key(root)
        if key not in seen:
            seen.add(key)
            result.append(root)
    return result


class Scanner:
    def __init__(
        self,
        history: History,
        config: AppConfig,
        whitelist: Whitelist,
        options: Optional[ScanOptions] = None,
        attribution_engine: Optional[AttributionEngine] = None,
        logger: Optional[logging.Logger] = None,
    ):
        self.history = history
        self.config = config
        self.whitelist = whitelist
        self.options = options or ScanOptions()
        self.attribution_engine = attribution_engine
        self.logger = logger or logging.getLogger(__name__)

    def _scope_allowed(self, name: str, attrs: Optional[int]) -> bool:
        if is_protected_name(name):
            return False
        if attrs is None:
            return False
        if attrs & FILE_ATTRIBUTE_HIDDEN and not self.options.include_hidden:
            return False
        if attrs & FILE_ATTRIBUTE_SYSTEM and not self.options.include_system:
            return False
        return True

    def _candidate_from_update(self, update: DirectoryUpdate) -> Candidate:
        alerts = []
        for alert in update.alerts:
            alerts.append(Alert(alert.severity, alert.message, update.path))
        return Candidate(
            directory_id=update.directory_id,
            path=update.path,
            observation=update.observation,
            source=update.source or Attribution("未确定", "unknown", "", "unknown"),
            event_kind=update.event_kind,
            alerts=alerts,
            previous_state=update.previous_state,
            previous_decision=update.previous_decision,
            file_changed=update.file_changed,
        )

    def scan(self, roots: Sequence[str]) -> ScanResult:
        roots = [normalize_path(root) for root in roots]
        scan_id = self.history.create_scan(
            roots,
            {**self.options.public_dict(), "tool_version": __version__},
            __version__,
        )
        result = ScanResult(scan_id=scan_id, roots=list(roots))
        self.logger.info("开始扫描根目录: %s", ", ".join(roots))

        # Existing records under the selected roots. Loaded before scanning so
        # newly discovered candidates are handled as new records.
        records_by_key: Dict[str, object] = {}
        for row in self.history.list_directories(roots):
            records_by_key[str(row["path_key"])] = row

        accessible_roots: List[str] = []
        root_volumes: Dict[str, VolumeInfo] = {}
        candidate_observations: Dict[str, Tuple[str, DirectoryObservation, VolumeInfo]] = {}
        processed_keys: Set[str] = set()

        for root in roots:
            root_key = path_key(root)
            try:
                entries = list(os.scandir(root))
            except OSError as exc:
                message = f"无法扫描根目录 {root}: {exc}"
                result.errors.append(message)
                self.logger.warning(message)
                continue
            accessible_roots.append(root)
            volume = get_volume_info(root)
            root_volumes[root_key] = volume

            for entry in entries:
                try:
                    st = entry.stat(follow_symlinks=False)
                    attrs = int(getattr(st, "st_file_attributes", 0) or 0)
                except OSError as exc:
                    # Only a problem worth reporting when it would otherwise be in scope.
                    if self._scope_allowed(entry.name, FILE_ATTRIBUTE_DIRECTORY):
                        result.errors.append(f"无法读取 {entry.path}: {exc}")
                    continue
                if not (attrs & FILE_ATTRIBUTE_DIRECTORY):
                    continue
                result.scanned_children += 1
                if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
                    # Do not treat links/mount points as empty directories. Tracked
                    # records are reconciled below.
                    continue
                if not self._scope_allowed(entry.name, attrs):
                    continue
                display_path = normalize_path(entry.path)
                if not is_direct_child(display_path, root):
                    continue
                if self.whitelist.matches(display_path):
                    continue
                key = path_key(display_path)
                try:
                    if has_any_entry(display_path):
                        continue
                except OSError as exc:
                    result.errors.append(f"无法读取 {display_path}: {exc}")
                    continue
                obs = observe_directory(display_path, include_metadata=True)
                if obs.state == "empty":
                    candidate_observations[key] = (display_path, obs, volume)
                elif obs.state not in {"nonempty"}:
                    result.errors.append(
                        f"无法确认 {display_path} 是否为空: {obs.error or obs.state}"
                    )

        # First handle candidates observed in this scan (new empties and known
        # empties that are currently eligible for review).
        for key, (display_path, obs, volume) in sorted(candidate_observations.items()):
            update = self.history.apply_observation(
                path=display_path,
                obs=obs,
                scan_id=scan_id,
                volume=volume,
                is_whitelisted=False,
                reconsider=self.options.reconsider,
                attribution_engine=self.attribution_engine,
            )
            if update is None:
                continue
            processed_keys.add(key)
            result.updates.append(update)
            if update.candidate:
                # A kept empty directory is only re-asked with --reconsider;
                # history returns candidate=True but may retain decision="kept".
                result.candidates.append(self._candidate_from_update(update))
            else:
                if update.decision == "kept":
                    result.kept.append(update.path)
                elif update.decision == "whitelisted":
                    result.whitelisted.append(update.path)
                for alert in update.alerts:
                    alert.path = update.path
                    result.alerts.append(alert)

        # Reconcile every tracked history record under accessible roots, even
        # when hidden/system filters mean it is not a candidate this run.
        for key, row in sorted(records_by_key.items()):
            if key in processed_keys:
                continue
            stored_path = str(row["path"])
            if not any(is_under_root(stored_path, root) for root in accessible_roots):
                continue
            if is_protected_name(os.path.basename(stored_path)):
                continue
            obs = observe_directory(stored_path, include_metadata=True)
            is_whitelisted = self.whitelist.matches(stored_path)
            volume = get_volume_info(stored_path)
            update = self.history.apply_observation(
                path=stored_path,
                obs=obs,
                scan_id=scan_id,
                volume=volume,
                is_whitelisted=is_whitelisted,
                reconsider=self.options.reconsider,
                attribution_engine=self.attribution_engine,
            )
            if update is None:
                continue
            result.updates.append(update)
            eligible = self._scope_allowed(os.path.basename(stored_path), obs.attrs)
            if obs.state == "empty" and update.candidate and not eligible:
                update.candidate = False
                update.alerts.append(
                    Alert(
                        "info",
                        "该历史目录当前仍为空，但按本次隐藏/系统目录筛选未列入候选。",
                        update.path,
                    )
                )
                result.filtered_empty.append(update.path)
            if update.candidate:
                # Normally eligible empties were found in the first pass; this
                # path covers a record whose parent became discoverable now.
                result.candidates.append(self._candidate_from_update(update))
            else:
                if update.decision == "kept":
                    result.kept.append(update.path)
                elif update.decision == "whitelisted":
                    result.whitelisted.append(update.path)
                elif obs.state == "empty" and eligible:
                    # Pending but suppressed for another reason; keep visible.
                    result.filtered_empty.append(update.path)
                for alert in update.alerts:
                    alert.path = update.path
                    result.alerts.append(alert)

        # De-duplicate and sort for deterministic reports.
        result.candidates.sort(key=lambda item: item.path.casefold())
        result.kept = sorted(set(result.kept), key=str.casefold)
        result.whitelisted = sorted(set(result.whitelisted), key=str.casefold)
        result.filtered_empty = sorted(set(result.filtered_empty), key=str.casefold)
        self.history.finish_scan(
            scan_id,
            candidates_count=len(result.candidates),
            alerts_count=len(result.alerts) + sum(len(c.alerts) for c in result.candidates),
            errors_count=len(result.errors),
        )
        self.logger.info(
            "扫描完成: 候选=%d, 提醒=%d, 保留=%d, 白名单=%d, 错误=%d",
            len(result.candidates),
            len(result.alerts),
            len(result.kept),
            len(result.whitelisted),
            len(result.errors),
        )
        return result
