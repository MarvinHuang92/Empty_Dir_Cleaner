"""Human-readable reports and JSON serialization."""

from __future__ import annotations

import sys
import textwrap
from datetime import datetime
from typing import Any, Dict, Iterable, Optional, Sequence, TextIO

from . import __version__
from .actions import block_reasons_for_candidate
from .attribution import CONFIDENCE_LABELS
from .config import AppConfig
from .models import Alert, Candidate, ReviewOutcome, ScanResult
from .scanner import ScanOptions
from .util import format_local, format_local_iso, format_stored_local
from .winfs import DirectoryObservation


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

DECISION_LABELS = {
    "kept": "用户保留",
    "whitelisted": "白名单",
    "deleted": "已由工具删除",
}

SEVERITY_LABELS = {
    "info": "提示",
    "notice": "注意",
    "warning": "警告",
    "alert": "重要",
}


def _wrap(text: str, width: int = 100, indent: str = "       ") -> str:
    if not text:
        return ""
    lines = textwrap.wrap(text, width=width, break_long_words=False, break_on_hyphens=False)
    return "\n".join(indent + line for line in lines)


def _attrs_label(attrs: Optional[int]) -> str:
    if attrs is None:
        return "未知"
    labels = []
    if attrs & 0x2:
        labels.append("隐藏")
    if attrs & 0x4:
        labels.append("系统")
    return "、".join(labels) if labels else "普通"


def _ads_label(obs: DirectoryObservation) -> str:
    if not obs.ads:
        return ""
    return "；".join(f"{item.get('name')} ({item.get('size')} B)" for item in obs.ads)


def _severity_label(severity: str) -> str:
    return SEVERITY_LABELS.get(severity, severity)


def observation_to_dict(obs: DirectoryObservation) -> Dict[str, Any]:
    return {
        "state": obs.state,
        "is_empty": obs.is_empty,
        "attrs": obs.attrs,
        "creation_epoch": obs.creation_epoch,
        "creation_local": format_local_iso(obs.creation_epoch),
        "last_write_epoch": obs.last_write_epoch,
        "last_write_local": format_local_iso(obs.last_write_epoch),
        "file_id": obs.file_id,
        "owner": obs.owner,
        "owner_sid": obs.owner_sid,
        "ads": list(obs.ads),
        "error": obs.error,
    }


def alert_to_dict(alert: Alert) -> Dict[str, Any]:
    return {
        "path": alert.path,
        "severity": alert.severity,
        "severity_label": _severity_label(alert.severity),
        "message": alert.message,
    }


def candidate_to_dict(candidate: Candidate) -> Dict[str, Any]:
    block_reasons = block_reasons_for_candidate(candidate)
    return {
        "directory_id": candidate.directory_id,
        "path": candidate.path,
        "event_kind": candidate.event_kind,
        "event_label": EVENT_LABELS.get(candidate.event_kind, candidate.event_kind),
        "observation": observation_to_dict(candidate.observation),
        "source": {
            "source": candidate.source.source,
            "confidence": candidate.source.confidence,
            "confidence_label": CONFIDENCE_LABELS.get(
                candidate.source.confidence, candidate.source.confidence
            ),
            "evidence": candidate.source.evidence,
            "kind": candidate.source.kind,
        },
        "alerts": [alert_to_dict(alert) for alert in candidate.alerts],
        "previous_state": candidate.previous_state,
        "previous_decision": candidate.previous_decision,
        "file_changed": candidate.file_changed,
        "has_ads": candidate.has_ads,
        "deletable_by_tool": not block_reasons,
        "delete_block_reasons": block_reasons,
    }


def scan_result_to_dict(
    result: ScanResult,
    *,
    config: AppConfig,
    options: ScanOptions,
    now: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "tool": "emptydirs",
        "version": __version__,
        "scan_id": result.scan_id,
        "generated_at": now or datetime.now().astimezone().isoformat(timespec="seconds"),
        "roots": list(result.roots),
        "options": options.public_dict(),
        "db_path": str(config.db_path),
        "summary": {
            "scanned_children": result.scanned_children,
            "candidates": len(result.candidates),
            "alerts": len(result.alerts) + sum(len(c.alerts) for c in result.candidates),
            "kept": len(result.kept),
            "whitelisted": len(result.whitelisted),
            "filtered_empty": len(result.filtered_empty),
            "errors": len(result.errors),
        },
        "candidates": [candidate_to_dict(candidate) for candidate in result.candidates],
        "alerts": [alert_to_dict(alert) for alert in result.alerts],
        "kept": list(result.kept),
        "whitelisted": list(result.whitelisted),
        "filtered_empty": list(result.filtered_empty),
        "errors": list(result.errors),
    }


def render_scan(
    result: ScanResult,
    *,
    config: AppConfig,
    options: ScanOptions,
    output: TextIO = sys.stdout,
    will_review: bool = False,
) -> None:
    print("=" * 78, file=output)
    print(" 磁盘根目录空目录检查", file=output)
    print(f" 版本 {__version__} | 扫描 ID {result.scan_id} | 历史库 {config.db_path}", file=output)
    print(" 范围(仅直接子目录): " + ("; ".join(result.roots) or "（无）"), file=output)
    print(
        " 口径: 空=无任何直接子项(含隐藏/系统项); "
        f"隐藏目录={'检查' if options.include_hidden else '跳过'}; "
        f"系统目录={'检查' if options.include_system else '跳过'}",
        file=output,
    )
    print("=" * 78, file=output)
    print(
        f"检查了 {result.scanned_children} 个根目录直接子目录；"
        f"候选空目录 {len(result.candidates)} 个；"
        f"历史/状态提醒 {len(result.alerts) + sum(len(c.alerts) for c in result.candidates)} 条。",
        file=output,
    )

    if result.alerts:
        print("\n【历史回访与状态提醒】", file=output)
        for alert in result.alerts:
            print(
                f"  [{_severity_label(alert.severity)}] {alert.path or ''}\n"
                f"      {alert.message}",
                file=output,
            )

    if result.candidates:
        print("\n【空目录候选】", file=output)
        for index, candidate in enumerate(result.candidates, start=1):
            obs = candidate.observation
            tags = [EVENT_LABELS.get(candidate.event_kind, candidate.event_kind)]
            if candidate.has_ads:
                tags.append("含 ADS，本工具不删除")
            block_reasons = block_reasons_for_candidate(candidate)
            if block_reasons and not candidate.has_ads:
                tags.append("来源未确认，不提供删除")
            print(f"\n  {index}. {candidate.path}  [{'；'.join(tags)}]", file=output)
            print(
                f"     创建 {format_local(obs.creation_epoch)} | "
                f"最后写入 {format_local(obs.last_write_epoch)} | "
                f"属主 {obs.owner or '未知'} | 属性 {_attrs_label(obs.attrs)}",
                file=output,
            )
            print(
                f"     来源 {candidate.source.source}"
                f"（置信度：{CONFIDENCE_LABELS.get(candidate.source.confidence, candidate.source.confidence)}）：",
                file=output,
            )
            if candidate.source.evidence:
                print(_wrap(candidate.source.evidence), file=output)
            if obs.ads:
                print(f"     额外数据流: {_ads_label(obs)}", file=output)
            for reason in block_reasons:
                print(f"     不可删除原因: {reason}", file=output)
            for alert in candidate.alerts:
                print(f"     提醒 [{_severity_label(alert.severity)}] {alert.message}", file=output)
    else:
        print("\n本次没有需要复核的空目录候选。", file=output)

    if result.kept:
        print(f"\n【此前选择保留的空目录】{len(result.kept)} 个（本次不重复询问）", file=output)
        for path in result.kept:
            print(f"  - {path}", file=output)
    if result.whitelisted:
        print(f"\n【白名单中的空目录】{len(result.whitelisted)} 个（受保护）", file=output)
        for path in result.whitelisted:
            print(f"  - {path}", file=output)
    if result.filtered_empty:
        print(
            f"\n【历史空目录，但按本次隐藏/系统筛选不在候选范围】{len(result.filtered_empty)} 个",
            file=output,
        )
        for path in result.filtered_empty:
            print(f"  - {path}", file=output)
    if result.errors:
        print("\n【读取错误】", file=output)
        for message in result.errors:
            print(f"  ! {message}", file=output)

    print("", file=output)
    if will_review:
        print("扫描已完成。接下来逐项复核；默认不删除。", file=output)
    else:
        print(
            "本次为只读扫描，未删除任何目录。"
            "若需逐项确认删除，请使用 start.bat，或运行 scan --review。",
            file=output,
        )


def render_review_summary(outcome: ReviewOutcome, output: TextIO = sys.stdout) -> None:
    print("", file=output)
    print("=" * 78, file=output)
    print(
        f"复核结果: 删除 {len(outcome.deleted)} 个；保留 {len(outcome.kept)} 个；"
        f"加入白名单 {len(outcome.whitelisted)} 个；跳过 {len(outcome.skipped)} 个；"
        f"失败 {len(outcome.failed)} 个。",
        file=output,
    )
    if outcome.quit:
        print("你选择了提前结束复核；剩余候选保持原状，未删除。", file=output)
    if outcome.deleted:
        print("已删除的目录仍保留在历史库中，后续扫描会继续回访。", file=output)
    print("=" * 78, file=output)


def row_to_dict(row: Any, events: Optional[Iterable[Any]] = None) -> Dict[str, Any]:
    data = {key: row[key] for key in row.keys()}
    data["state_label"] = STATE_LABELS.get(data.get("last_state"), data.get("last_state"))
    data["decision_label"] = DECISION_LABELS.get(data.get("last_decision"), data.get("last_decision"))
    data["source"] = {
        "source": data.get("attribution_source") or "未确定",
        "confidence": data.get("attribution_confidence") or "unknown",
        "confidence_label": CONFIDENCE_LABELS.get(
            data.get("attribution_confidence") or "unknown", "未知"
        ),
        "evidence": data.get("attribution_evidence") or "",
        "kind": data.get("attribution_kind") or "unknown",
    }
    if events is not None:
        data["events"] = [
            {
                "at": event["at"],
                "kind": event["kind"],
                "severity": event["severity"],
                "message": event["message"],
            }
            for event in events
        ]
    return data


def render_history(
    rows: Sequence[Any],
    *,
    config: AppConfig,
    output: TextIO = sys.stdout,
) -> None:
    print("=" * 78, file=output)
    print(" 历史库：曾经发现过的空目录", file=output)
    print(f" 历史库 {config.db_path} | 记录 {len(rows)} 条", file=output)
    print("=" * 78, file=output)
    if not rows:
        print("历史库还是空的。先运行一次 scan。", file=output)
        return
    for row in rows:
        path = row["path"]
        state = STATE_LABELS.get(row["last_state"], row["last_state"] or "未知")
        decision = DECISION_LABELS.get(row["last_decision"], row["last_decision"] or "未决定")
        created = format_local(row["last_creation_epoch"])
        checked = format_local(row["last_write_epoch"])
        source = row["attribution_source"] or "未确定"
        confidence = CONFIDENCE_LABELS.get(row["attribution_confidence"] or "unknown", "未知")
        marker = ""
        if row["last_state"] == "nonempty" and int(row["deletion_count"] or 0) > 0:
            marker = "  ← 曾删除后又出现且非空，建议保留/白名单"
        print(f"\n  {path}{marker}", file=output)
        print(
            f"     当前={state} | 决定={decision} | 创建时间(FS)={created} | 最后写入(FS)={checked}",
            file=output,
        )
        print(f"     首次发现={format_stored_local(row['first_seen_at'])} | "
              f"最后检查={format_stored_local(row['last_checked_at'])}", file=output)
        print(
            f"     来源={source}（置信度：{confidence}）| "
            f"删除 {int(row['deletion_count'] or 0)} 次 | 重建 {int(row['recreation_count'] or 0)} 次",
            file=output,
        )
        if row["last_owner"]:
            print(
                f"     属主={row['last_owner']} | File ID={row['last_file_id'] or '—'}",
                file=output,
            )
        if row["attribution_evidence"]:
            print(_wrap("依据：" + row["attribution_evidence"]), file=output)
        if row["notes"]:
            print(_wrap("备注：" + row["notes"]), file=output)
    print("", file=output)
    print(
        "历史库不会丢弃已删除/已保留记录；每次 scan 都会回访这些路径并记录状态变化。",
        file=output,
    )
