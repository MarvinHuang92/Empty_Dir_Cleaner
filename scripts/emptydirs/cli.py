"""Command-line entry point."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from logging.handlers import RotatingFileHandler
from typing import List, Optional, Sequence

from . import __version__
from .attribution import AttributionEngine, CONFIDENCE_LABELS
from .config import AppConfig, load_config
from .history import History
from .reporting import (
    render_history,
    render_review_summary,
    render_scan,
    row_to_dict,
    scan_result_to_dict,
)
from .reviewer import review_candidates
from .scanner import ScanOptions, Scanner, resolve_roots
from .util import normalize_path
from .whitelist import Whitelist
from .winfs import is_admin


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def setup_logging(config: AppConfig, verbose: bool = False) -> logging.Logger:
    logger = logging.getLogger("emptydirs")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.propagate = False
    if not logger.handlers:
        try:
            config.log_dir.mkdir(parents=True, exist_ok=True)
            handler = RotatingFileHandler(
                str(config.log_dir / "emptydirs.log"),
                maxBytes=1024 * 1024,
                backupCount=3,
                encoding="utf-8",
            )
            handler.setFormatter(
                logging.Formatter("%(asctime)s %(levelname)s %(message)s")
            )
            logger.addHandler(handler)
        except OSError:
            logger.addHandler(logging.NullHandler())
    return logger


def _add_scan_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--drive",
        action="append",
        default=[],
        metavar="D",
        help="只扫描指定盘符（可重复），例如 --drive D 或 --drive D:\\",
    )
    parser.add_argument(
        "--path",
        action="append",
        default=[],
        metavar="DIR",
        help="扫描指定目录的直接子目录（可重复）；默认是各本地固定盘根目录",
    )
    parser.add_argument("--include-hidden", action="store_true", help="包含隐藏目录")
    parser.add_argument("--include-system", action="store_true", help="包含系统目录")
    parser.add_argument("--include-all", action="store_true", help="同时包含隐藏与系统目录")
    parser.add_argument("--include-removable", action="store_true", help="自动选盘时包含可移动盘")
    parser.add_argument("--include-network", action="store_true", help="自动选盘时包含网络盘")
    parser.add_argument(
        "--reconsider",
        action="store_true",
        help="把此前选择“保留”且仍为空的目录也重新列入复核（默认不再询问）",
    )
    parser.add_argument(
        "--review",
        action="store_true",
        help="扫描后逐项复核；默认保留，只有明确输入 y 才删除",
    )
    parser.add_argument("--json", action="store_true", help="输出 JSON；不能与 --review 同用")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="empty_dirs",
        description=(
            "查找 Windows 驱动器根目录下的空目录，维护本地历史库，并在用户逐项确认后"
            "非递归地删除空目录。默认只读；删除必须显式使用 --review。"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例:\n"
            "  start.bat                     扫描并逐项复核（推荐）\n"
            "  python scripts\\empty_dirs.py scan --review\n"
            "  python scripts\\empty_dirs.py scan --include-all\n"
            "  python scripts\\empty_dirs.py history\n"
            "  python scripts\\empty_dirs.py annotate \"D:\\ExampleCache\" "
            "--source \"示例程序\" --confidence high --evidence \"...\"\n"
        ),
    )
    parser.add_argument("--config", help="配置文件路径（默认 cfg/config.json）")
    parser.add_argument("--db", help="历史数据库路径（默认 data/history.db）")
    parser.add_argument("--verbose", action="store_true", help="额外日志")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser(
        "scan",
        help="扫描根目录并更新历史库（只读；加 --review 才进入逐项确认删除）",
    )
    _add_scan_arguments(p_scan)

    p_hist = sub.add_parser("history", help="查看历史库中的目录与回访状态")
    p_hist.add_argument("--json", action="store_true", help="输出 JSON")
    p_hist.add_argument("--path", help="只看该路径/目录以下的记录")
    p_hist.add_argument(
        "--state",
        choices=["empty", "nonempty", "missing", "inaccessible", "reparse", "not_directory"],
        help="只看某个当前状态",
    )
    p_hist.add_argument("--deleted-only", action="store_true", help="只看曾被工具删除过的记录")
    p_hist.add_argument("--limit", type=int, default=0, help="最多显示多少条（0=全部）")

    p_annot = sub.add_parser("annotate", help="人工标注某个历史目录的来源与证据")
    p_annot.add_argument("path", help="目录路径（必须已存在于历史库，先运行 scan）")
    p_annot.add_argument("--source", required=True, help="来源/创建者")
    p_annot.add_argument(
        "--confidence",
        required=True,
        choices=["high", "medium", "low", "unknown"],
        help="置信度",
    )
    p_annot.add_argument("--evidence", default="", help="证据/依据")
    p_annot.add_argument("--notes", help="备注（可选）")

    p_wl = sub.add_parser("whitelist", help="维护手动白名单（cfg/whitelist.txt）")
    wl_sub = p_wl.add_subparsers(dest="whitelist_action", required=True)
    wl_sub.add_parser("list", help="列出白名单")
    p_wl_add = wl_sub.add_parser("add", help="添加一条白名单（完整路径或名称/通配符）")
    p_wl_add.add_argument("value")
    p_wl_rm = wl_sub.add_parser("remove", help="删除一条完全相同的白名单条目")
    p_wl_rm.add_argument("value")

    return parser


def _require_admin(command: str) -> bool:
    if is_admin():
        return True
    print(
        "错误：扫描与删除需要管理员权限。\n"
        "请右键 start.bat 选择“以管理员身份运行”，或在“以管理员身份运行”的终端中执行。",
        file=sys.stderr,
    )
    return False


def _make_scan_options(config: AppConfig, args: argparse.Namespace) -> ScanOptions:
    return ScanOptions(
        include_hidden=bool(config.include_hidden or args.include_hidden or args.include_all),
        include_system=bool(config.include_system or args.include_system or args.include_all),
        include_removable=bool(config.include_removable or args.include_removable),
        include_network=bool(config.include_network or args.include_network),
        reconsider=bool(args.reconsider),
    )


def _cmd_scan(args: argparse.Namespace, config: AppConfig, logger: logging.Logger) -> int:
    if not _require_admin("scan"):
        return 2
    if args.json and args.review:
        print("错误：--json 不能与 --review 同时使用。", file=sys.stderr)
        return 2
    options = _make_scan_options(config, args)
    try:
        roots = resolve_roots(config, drives=args.drive, paths=args.path, options=options)
    except ValueError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    if not roots:
        print("错误：没有可扫描的根目录（可能没有就绪的本地固定盘）。", file=sys.stderr)
        return 2

    history: Optional[History] = None
    try:
        whitelist = Whitelist(config.whitelist_path)
        engine = AttributionEngine.load()
        history = History(config.db_path)
        scanner = Scanner(
            history=history,
            config=config,
            whitelist=whitelist,
            options=options,
            attribution_engine=engine,
            logger=logger,
        )
        result = scanner.scan(roots)
        if args.json:
            payload = scan_result_to_dict(result, config=config, options=options)
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0

        render_scan(
            result,
            config=config,
            options=options,
            output=sys.stdout,
            will_review=bool(args.review),
        )
        if not args.review:
            return 0
        if not result.candidates:
            print("\n没有需要逐项复核的候选。", file=sys.stdout)
            return 0
        if not sys.stdin.isatty():
            print(
                "\n交互式复核需要真实终端（TTY）；本次只完成了扫描，未删除任何目录。\n"
                "请在资源管理器中运行 start.bat，或直接在终端运行本命令。",
                file=sys.stdout,
            )
            return 0
        outcome = review_candidates(
            history,
            result.candidates,
            roots=result.roots,
            whitelist=whitelist,
            scan_id=result.scan_id,
            options=options,
            input_func=input,
            output=sys.stdout,
        )
        render_review_summary(outcome, output=sys.stdout)
        return 0
    except KeyboardInterrupt:
        print("\n已中断；未完成的复核项不会被删除。", file=sys.stderr)
        return 130
    except Exception as exc:
        logger.exception("scan 失败: %s", exc)
        print(f"错误：{exc}", file=sys.stderr)
        return 1
    finally:
        if history is not None:
            history.close()


def _cmd_history(args: argparse.Namespace, config: AppConfig, logger: logging.Logger) -> int:
    try:
        with History(config.db_path) as history:
            rows: List[object] = history.list_directories()
            if args.path:
                from .util import is_under_root, same_path

                target = normalize_path(args.path)
                rows = [
                    row
                    for row in rows
                    if same_path(str(row["path"]), target)
                    or is_under_root(str(row["path"]), target)
                ]
            if args.state:
                rows = [row for row in rows if row["last_state"] == args.state]
            if args.deleted_only:
                rows = [row for row in rows if int(row["deletion_count"] or 0) > 0]
            rows.sort(key=lambda row: str(row["path"]).casefold())
            if args.limit:
                rows = rows[: args.limit]
            if args.json:
                payload = {
                    "tool": "emptydirs",
                    "version": __version__,
                    "db_path": str(config.db_path),
                    "count": len(rows),
                    "records": [row_to_dict(row) for row in rows],
                }
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                render_history(rows, config=config)
        return 0
    except Exception as exc:
        logger.exception("history 失败: %s", exc)
        print(f"错误：{exc}", file=sys.stderr)
        return 1


def _cmd_annotate(args: argparse.Namespace, config: AppConfig, logger: logging.Logger) -> int:
    try:
        with History(config.db_path) as history:
            ok = history.annotate(
                args.path,
                source=args.source,
                confidence=args.confidence,
                evidence=args.evidence,
                notes=args.notes,
            )
            if not ok:
                print(
                    "错误：历史库中没有这个路径。请先运行 scan（必要时加 --include-hidden / "
                    "--include-system / --include-all），再标注。",
                    file=sys.stderr,
                )
                return 1
            print(
                f"已标注 {normalize_path(args.path)}\n"
                f"  来源：{args.source}（置信度：{CONFIDENCE_LABELS[args.confidence]}）\n"
                f"  依据：{args.evidence or '（空）'}"
            )
            return 0
    except Exception as exc:
        logger.exception("annotate 失败: %s", exc)
        print(f"错误：{exc}", file=sys.stderr)
        return 1


def _cmd_whitelist(args: argparse.Namespace, config: AppConfig) -> int:
    whitelist = Whitelist(config.whitelist_path)
    if args.whitelist_action == "list":
        entries = whitelist.entries()
        print(f"白名单文件：{config.whitelist_path}")
        if not entries:
            print("（空）")
        for item in entries:
            print(f"  {item}")
        return 0
    if args.whitelist_action == "add":
        try:
            added = whitelist.add("", raw_value=args.value)
        except (OSError, ValueError) as exc:
            print(f"错误：{exc}", file=sys.stderr)
            return 1
        print("已加入白名单。" if added else "该条目已存在。")
        return 0
    if args.whitelist_action == "remove":
        try:
            removed = whitelist.remove(args.value)
        except OSError as exc:
            print(f"错误：{exc}", file=sys.stderr)
            return 1
        print("已移除。" if removed else "未找到完全相同的条目。")
        return 0
    return 2


def main(argv: Optional[Sequence[str]] = None) -> int:
    _configure_stdio()
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config, args.db)
    except Exception as exc:
        print(f"错误：读取配置失败：{exc}", file=sys.stderr)
        return 2
    logger = setup_logging(config, verbose=bool(getattr(args, "verbose", False)))
    if args.command == "scan":
        return _cmd_scan(args, config, logger)
    if args.command == "history":
        return _cmd_history(args, config, logger)
    if args.command == "annotate":
        return _cmd_annotate(args, config, logger)
    if args.command == "whitelist":
        return _cmd_whitelist(args, config)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
