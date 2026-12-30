"""Interactive, per-directory review and safe non-recursive deletion."""

from __future__ import annotations

import sys
import textwrap
from typing import Callable, Optional, Sequence, TextIO

from .actions import (
    block_reasons_for_candidate,
    perform_delete,
    perform_keep,
    perform_whitelist,
)
from .attribution import CONFIDENCE_LABELS
from .history import History
from .models import Candidate, ReviewOutcome
from .scanner import ScanOptions
from .util import format_local
from .whitelist import Whitelist
from .winfs import FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_SYSTEM, DirectoryObservation


EVENT_LABELS = {
    "new_empty": "首次发现空目录",
    "still_empty": "此前已列为候选，仍为空",
    "recreated_empty": "曾删除后同名重建（当前为空）",
    "recreated_nonempty": "曾删除后重建（当前非空）",
    "became_empty": "此前非空，现在变为空",
    "empty_reappeared": "历史空目录重新出现",
    "no_longer_whitelisted": "已不在白名单，仍为空",
    "kept_empty": "此前选择保留，仍为空",
    "whitelisted_empty": "白名单目录，仍为空",
}

STATE_LABELS = {
    "empty": "空",
    "nonempty": "非空",
    "missing": "不存在",
    "inaccessible": "无法读取",
    "reparse": "重解析点",
    "not_directory": "不是目录",
}


def _wrap(text: str, width: int = 96, indent: str = "      ") -> str:
    if not text:
        return ""
    lines = textwrap.wrap(text, width=width, break_long_words=False, break_on_hyphens=False)
    return "\n".join(indent + line for line in lines)


def _attrs_label(attrs: Optional[int]) -> str:
    if attrs is None:
        return "未知"
    labels = []
    if attrs & FILE_ATTRIBUTE_HIDDEN:
        labels.append("隐藏")
    if attrs & FILE_ATTRIBUTE_SYSTEM:
        labels.append("系统")
    return "、".join(labels) if labels else "普通"


def _ads_text(obs: DirectoryObservation) -> str:
    if not obs.ads:
        return ""
    parts = []
    for item in obs.ads:
        name = str(item.get("name", ""))
        size = int(item.get("size", 0))
        parts.append(f"{name} ({size} 字节)")
    return "；".join(parts)


def _show_candidate(
    index: int,
    total: int,
    candidate: Candidate,
    block_reasons: Sequence[str],
    output: TextIO,
) -> None:
    obs = candidate.observation
    source = candidate.source
    print("", file=output)
    print(f"[{index}/{total}] {candidate.path}", file=output)
    print(
        f"  创建 {format_local(obs.creation_epoch)} | "
        f"最后写入 {format_local(obs.last_write_epoch)} | "
        f"属主 {obs.owner or '未知'} | 属性 {_attrs_label(obs.attrs)}",
        file=output,
    )
    print(
        f"  来源 {source.source}（置信度：{CONFIDENCE_LABELS.get(source.confidence, source.confidence)}）",
        file=output,
    )
    print(_wrap("依据：" + source.evidence), file=output)
    print(f"  历史 {EVENT_LABELS.get(candidate.event_kind, candidate.event_kind)}", file=output)
    if obs.file_id:
        print(f"  File ID {obs.file_id}", file=output)
    if obs.ads:
        print(f"  警告 含额外数据流：{_ads_text(obs)}", file=output)
        print("       本工具不删除含 ADS 的目录；删除会连同这些数据一起丢失。", file=output)
    if block_reasons:
        print("  不可删除：", file=output)
        for reason in block_reasons:
            print(f"    - {reason}", file=output)
    for alert in candidate.alerts:
        print(f"  提醒 [{alert.severity}] {alert.message}", file=output)


def _ask_choice(
    block_reasons: Sequence[str],
    input_func: Callable[[str], str],
    output: TextIO,
) -> str:
    if block_reasons:
        prompt = "  [w=加入白名单 / Enter=保留 / q=退出] > "
    else:
        prompt = "  [y=删除 / Enter/N=保留 / w=加入白名单 / q=退出] > "
    valid = {
        "": "n",
        "n": "n",
        "no": "n",
        "否": "n",
        "y": "y",
        "yes": "y",
        "是": "y",
        "w": "w",
        "白名单": "w",
        "q": "q",
        "退出": "q",
    }
    while True:
        try:
            answer = input_func(prompt)
        except (EOFError, KeyboardInterrupt):
            print("", file=output)
            return "q"
        choice = valid.get(answer.strip().lower())
        if choice is None:
            print("  输入无效，请重新选择。", file=output)
            continue
        if choice == "y" and block_reasons:
            print("  当前不允许删除：", file=output)
            for reason in block_reasons:
                print(f"    - {reason}", file=output)
            print("  请先编辑来源/解决提示后再试，或选择保留/白名单。", file=output)
            continue
        return choice


def review_candidates(
    history: History,
    candidates: Sequence[Candidate],
    *,
    roots: Sequence[str],
    whitelist: Whitelist,
    scan_id: int,
    options: Optional[ScanOptions] = None,
    input_func: Callable[[str], str] = input,
    output: TextIO = sys.stdout,
) -> ReviewOutcome:
    """Review candidates one by one. Only an explicit "y" can lead to deletion."""
    options = options or ScanOptions()
    outcome = ReviewOutcome()
    if not candidates:
        return outcome
    print("", file=output)
    print("逐项复核：默认保留；只有输入 y 才会删除，且删除前会再次检查。", file=output)
    print("  来源未确认/置信度低或含 ADS 的目录不提供删除。", file=output)
    print("  w = 写入 cfg/whitelist.txt 并保留；q = 结束复核（不删除剩余项）", file=output)
    total = len(candidates)
    for index, candidate in enumerate(candidates, start=1):
        row = history.get_directory(candidate.directory_id)
        confidence = str(row["attribution_confidence"]) if row else candidate.source.confidence
        block_reasons = block_reasons_for_candidate(
            candidate, source_confidence=confidence
        )
        _show_candidate(index, total, candidate, block_reasons, output)
        choice = _ask_choice(block_reasons, input_func, output)
        if choice == "q":
            outcome.quit = True
            print("  已结束复核；未处理的目录保持原状。", file=output)
            break
        if choice == "n":
            perform_keep(history, candidate, scan_id)
            outcome.kept.append(candidate.path)
            print("  已保留（不删除）。", file=output)
            continue
        if choice == "w":
            result = perform_whitelist(history, candidate, whitelist, scan_id)
            if result.ok:
                outcome.whitelisted.append(candidate.path)
                print(f"  已加入白名单：{candidate.path}", file=output)
            else:
                outcome.skipped.append(candidate.path)
                print(f"  {result.message}", file=output)
            continue
        if choice == "y":
            result = perform_delete(
                history,
                candidate,
                roots=roots,
                whitelist=whitelist,
                options=options,
                scan_id=scan_id,
            )
            if result.ok:
                outcome.deleted.append(candidate.path)
            elif result.status == "failed":
                outcome.failed.append(candidate.path)
            else:
                outcome.skipped.append(candidate.path)
            print(f"  {result.message}", file=output)
    history.add_scan_outcomes(
        scan_id,
        kept=len(outcome.kept),
        whitelisted=len(outcome.whitelisted),
        deleted=len(outcome.deleted),
    )
    return outcome
