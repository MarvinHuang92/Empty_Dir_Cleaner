#!/usr/bin/env python3
"""Launch the local browser GUI for Empty Dir Cleaner."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from emptydirs import __version__  # noqa: E402
from emptydirs.config import load_config  # noqa: E402
from emptydirs.demo_sandbox import prepare_demo_environment  # noqa: E402
from emptydirs.gui import run_gui  # noqa: E402
from emptydirs.util import normalize_path  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="empty_dirs_gui",
        description="Empty Dir Cleaner 的本地图形界面（仅监听 127.0.0.1）。",
    )
    parser.add_argument("--config", help="配置文件路径（默认 cfg/config.json；缺失则用默认值）")
    parser.add_argument("--db", help="历史数据库路径（默认 data/history.db）")
    parser.add_argument("--path", action="append", default=[], help="只扫描指定目录的直接子目录（需管理员）")
    parser.add_argument("--demo", action="store_true", help="启动无害化演示沙箱，不扫描真实磁盘、不需要管理员")
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="本地监听端口覆盖（默认按 cfg 的 server 端口映射/区间，未配置则由系统分配空闲端口）",
    )
    parser.add_argument("--no-browser", action="store_true", help="不自动打开浏览器（测试/调试）")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    if args.demo:
        try:
            demo = prepare_demo_environment()
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"错误：准备演示沙箱失败：{exc}", file=sys.stderr)
            return 2
        print(f"演示沙箱：{demo.base}")
        return run_gui(
            demo.config,
            roots_override=demo.roots,
            sandbox=True,
            demo=True,
            port=args.port,
            no_browser=args.no_browser,
        )

    try:
        config = load_config(args.config, args.db)
    except Exception as exc:
        print(f"错误：读取配置失败：{exc}", file=sys.stderr)
        return 2
    roots = [normalize_path(item) for item in args.path] if args.path else None
    return run_gui(
        config,
        roots_override=roots,
        sandbox=False,
        demo=False,
        port=args.port,
        no_browser=args.no_browser,
    )


if __name__ == "__main__":
    raise SystemExit(main())
