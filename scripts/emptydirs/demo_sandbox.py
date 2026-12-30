"""Create a harmless, disposable sandbox environment for the GUI demo.

Everything lives under `<repo>/tmp/demo_sandbox/run_<unique>/` and is never
included in Git. The demo uses only fictional names and fictional source notes.
It does not scan real drive roots and does not require administrator rights.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import List, Optional

from .attribution import AttributionEngine
from .config import AppConfig, load_local_server_mapping, repo_root_from_module
from .history import History
from .scanner import ScanOptions, Scanner
from .whitelist import Whitelist


@dataclass
class DemoEnvironment:
    base: Path
    root: Path
    config: AppConfig
    roots: List[str]
    db_path: Path
    whitelist_path: Path


def _write_ads(path: Path, stream: str, data: bytes) -> bool:
    try:
        with open(f"{path}:{stream}", "wb") as handle:
            handle.write(data)
        return True
    except OSError:
        return False


def prepare_demo_environment(repo_root: Optional[Path] = None) -> DemoEnvironment:
    """Create a fresh per-run sandbox with sample empty directories and notes."""
    root_repo = (repo_root or repo_root_from_module()).resolve()
    tmp_root = (root_repo / "tmp").resolve()
    run_name = "run_" + datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + secrets.token_hex(3)
    base = (tmp_root / "demo_sandbox" / run_name).resolve()
    if tmp_root not in base.parents:
        raise RuntimeError("demo 沙箱路径异常，拒绝创建")
    root = base / "root"
    root.mkdir(parents=True, exist_ok=True)

    db_path = base / "history.db"
    whitelist_path = base / "whitelist.txt"
    # The demo is a sandbox for data, not for ports: bind according to the same
    # machine-local port-allocation mapping as normal mode (public fallback is
    # an OS-assigned loopback port when cfg/config.json is absent).
    server_port, server_port_range = load_local_server_mapping(root_repo)
    local_config_path = root_repo / "cfg" / "config.json"
    config = AppConfig(
        repo_root=root_repo,
        config_path=local_config_path if local_config_path.exists() else root_repo / "cfg" / "config.example.json",
        db_path=db_path,
        whitelist_path=whitelist_path,
        log_dir=base / "logs",
        drives="auto",
        include_hidden=False,
        include_system=False,
        server_port=server_port,
        server_port_range=server_port_range,
    )
    whitelist = Whitelist(whitelist_path)

    example_cache = root / "ExampleCache"
    demo_logs = root / "DemoLogs"
    unresearched = root / "UnresearchedDir"
    ads_marked = root / "AdsMarked"
    whitelisted = root / "WhitelistedCache"
    reappeared = root / "ReappearedCache"
    not_empty = root / "NotEmpty"
    nested_parent = root / "NestedParent"
    svi = root / "System Volume Information"
    for directory in (
        example_cache,
        demo_logs,
        unresearched,
        ads_marked,
        whitelisted,
        reappeared,
        not_empty,
        nested_parent,
        svi,
    ):
        directory.mkdir(parents=True, exist_ok=True)
    (not_empty / "contains-a-file.txt").write_text(
        "This directory is not empty and must not be listed as a candidate.\n",
        encoding="utf-8",
    )
    (nested_parent / "DeepEmpty").mkdir()
    ads_created = _write_ads(ads_marked, "demo-marker", b"harmless demo stream")
    whitelist.add(str(whitelisted))

    # Seed history by scanning the sandbox once. No real disks are involved.
    engine = AttributionEngine(apps=[])  # no real registry/app probing in demo
    history = History(db_path)
    try:
        options = ScanOptions()
        scanner = Scanner(history, config, whitelist, options=options, attribution_engine=engine)
        result = scanner.scan([str(root)])
        by_path = {candidate.path: candidate for candidate in result.candidates}

        def annotate(directory: Path, source: str, confidence: str, evidence: str, notes: str) -> None:
            history.annotate(
                str(directory),
                source=source,
                confidence=confidence,
                evidence=evidence,
                notes=notes,
            )

        annotate(
            example_cache,
            "演示程序 A 的缓存目录",
            "high",
            "无害化演示：这是虚构的来源笔记，用来展示“已确认来源”的空目录。",
            "演示数据，非真实来源。",
        )
        annotate(
            demo_logs,
            "演示程序 B 的日志目录",
            "medium",
            "无害化演示：中等置信度来源；可以进行删除演练。",
            "演示数据。",
        )
        if ads_created:
            annotate(
                ads_marked,
                "演示来源（带附加数据流）",
                "high",
                "无害化演示：该目录带有一个无害的自定义备用数据流。",
                "即使来源已确认，本工具也不会删除含 ADS 的目录。",
            )
        annotate(
            reappeared,
            "演示程序 C 的周期性缓存",
            "high",
            "无害化演示：先前的目录被标记为已删除，随后同名目录再次出现。",
            "用于展示“曾删除后同名重建”的历史提醒。",
        )
        # Simulate a previously deleted directory that has been recreated empty.
        prior = by_path.get(str(reappeared))
        if prior is not None:
            os.rmdir(reappeared)
            history.record_deleted(
                prior.directory_id,
                deleted_file_id=prior.observation.file_id,
                scan_id=result.scan_id,
            )
            reappeared.mkdir()
    finally:
        history.close()

    return DemoEnvironment(
        base=base,
        root=root,
        config=config,
        roots=[str(root)],
        db_path=db_path,
        whitelist_path=whitelist_path,
    )
