"""Reusable candidate actions for the CLI reviewer and GUI backend.

All deletion goes through perform_delete(). It revalidates the filesystem and
source policy immediately before using the single non-recursive removal call.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import List, Optional, Sequence

from .history import History
from .models import Candidate
from .policy import delete_block_reasons
from .scanner import ScanOptions, is_protected_name
from .util import is_direct_child
from .whitelist import Whitelist
from .winfs import (
    FILE_ATTRIBUTE_HIDDEN,
    FILE_ATTRIBUTE_SYSTEM,
    DirectoryObservation,
    observe_directory,
    path_exists,
    remove_empty_directory,
)


@dataclass
class ActionResult:
    ok: bool
    message: str
    status: str = "ok"  # ok | blocked | failed | deleted
    error: Optional[str] = None


def block_reasons_for_candidate(
    candidate: Candidate,
    *,
    source_confidence: Optional[str] = None,
) -> List[str]:
    confidence = source_confidence if source_confidence is not None else candidate.source.confidence
    return delete_block_reasons(has_ads=candidate.has_ads, confidence=confidence)


def revalidate_for_delete(
    candidate: Candidate,
    roots: Sequence[str],
    options: ScanOptions,
    whitelist: Whitelist,
) -> tuple[Optional[DirectoryObservation], Optional[str]]:
    """Re-check immediately before deletion. Return (fresh observation, reason)."""
    path = candidate.path
    if not any(is_direct_child(path, root) for root in roots):
        return None, "路径已不是本次扫描根目录的直接子目录"
    if is_protected_name(os.path.basename(path)):
        return None, "系统保留目录，始终不删除"
    if whitelist.matches(path):
        return None, "路径现在命中白名单"
    obs = observe_directory(path, include_metadata=True)
    if obs.state != "empty":
        return None, f"目录当前状态已不是空目录（{obs.state}）"
    if obs.attrs is not None:
        if obs.attrs & FILE_ATTRIBUTE_HIDDEN and not options.include_hidden:
            return None, "目录现在带隐藏属性，但本次未启用隐藏目录检查"
        if obs.attrs & FILE_ATTRIBUTE_SYSTEM and not options.include_system:
            return None, "目录现在带系统属性，但本次未启用系统目录检查"
    if obs.ads:
        return None, "目录含额外数据流（ADS）；本工具不删除这类目录"
    if candidate.observation.file_id and obs.file_id and candidate.observation.file_id != obs.file_id:
        return None, "目录的 File ID 已变化（疑似已被删除并重建），请重新扫描"
    return obs, None


def perform_keep(history: History, candidate: Candidate, scan_id: int) -> ActionResult:
    history.record_kept(candidate.directory_id, scan_id=scan_id)
    return ActionResult(True, "已保留；后续扫描默认不再重复询问。")


def perform_whitelist(
    history: History,
    candidate: Candidate,
    whitelist: Whitelist,
    scan_id: int,
) -> ActionResult:
    try:
        whitelist.add(candidate.path)
    except OSError as exc:
        return ActionResult(False, f"加入白名单失败：{exc}", status="failed", error=str(exc))
    history.record_whitelisted(candidate.directory_id, scan_id=scan_id)
    return ActionResult(True, "已加入本机白名单；以后不会成为候选。")


def perform_delete(
    history: History,
    candidate: Candidate,
    *,
    roots: Sequence[str],
    whitelist: Whitelist,
    options: ScanOptions,
    scan_id: int,
) -> ActionResult:
    """Delete one confirmed empty candidate after policy and integrity checks."""
    row = history.get_directory(candidate.directory_id)
    if row is None:
        return ActionResult(False, "历史库中找不到该目录记录", status="failed")
    confidence = str(row["attribution_confidence"] or "unknown")
    reasons = delete_block_reasons(has_ads=candidate.has_ads, confidence=confidence)
    if reasons:
        return ActionResult(
            False,
            "当前不允许删除：" + "；".join(reasons),
            status="blocked",
            error="deletion_blocked",
        )
    fresh, reason = revalidate_for_delete(candidate, roots, options, whitelist)
    if fresh is None:
        text = reason or "复核未通过"
        history.record_delete_failed(candidate.directory_id, scan_id, text)
        return ActionResult(False, f"未删除：{text}。", status="blocked", error=text)
    try:
        # The only deletion primitive: non-recursive empty-directory removal.
        remove_empty_directory(candidate.path)
        if path_exists(candidate.path):
            raise OSError("删除调用完成但路径仍然存在")
    except OSError as exc:
        history.record_delete_failed(candidate.directory_id, scan_id, str(exc))
        return ActionResult(False, f"删除失败（未重试）：{exc}", status="failed", error=str(exc))
    deleted_file_id = fresh.file_id or candidate.observation.file_id
    history.record_deleted(
        candidate.directory_id,
        deleted_file_id=deleted_file_id,
        scan_id=scan_id,
    )
    return ActionResult(
        True,
        "已删除（非递归，仅空目录）。历史记录会继续保留并回访。",
        status="deleted",
    )
