"""Deletion policy shared by the CLI reviewer and the GUI backend.

The human makes the decision. The tool only allows deletion when it has a
reasonably established source (manual note or trusted built-in signature) and
the directory has no extra data streams. Unknown/low-confidence sources and
ADS-bearing directories are shown but never offered for deletion.
"""

from __future__ import annotations

from typing import List

from .attribution import CONFIDENCE_LABELS


KNOWN_SOURCE_CONFIDENCE = frozenset({"high", "medium"})


def confidence_label(confidence: str) -> str:
    return CONFIDENCE_LABELS.get(confidence, confidence or "未知")


def source_is_known(confidence: str) -> bool:
    return confidence in KNOWN_SOURCE_CONFIDENCE


def delete_block_reasons(*, has_ads: bool, confidence: str) -> List[str]:
    """Return human-readable reasons why a candidate must not be deleted."""
    reasons: List[str] = []
    if not source_is_known(confidence):
        reasons.append(
            f"来源未确认或置信度不足（当前：{confidence_label(confidence)}）；"
            "请先补充并保存来源笔记后再考虑删除。"
        )
    if has_ads:
        reasons.append("含额外数据流（ADS）；本工具不删除这类目录。")
    return reasons
