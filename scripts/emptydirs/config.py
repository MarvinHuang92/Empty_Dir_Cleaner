"""Configuration loading and path resolution."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union


def repo_root_from_module() -> Path:
    # scripts/emptydirs/config.py -> repository root
    return Path(__file__).resolve().parents[2]


@dataclass
class AppConfig:
    repo_root: Path
    config_path: Path
    db_path: Path
    whitelist_path: Path
    log_dir: Path
    drives: Union[str, List[str]] = "auto"
    include_removable: bool = False
    include_network: bool = False
    include_hidden: bool = False
    include_system: bool = False
    log_level: str = "INFO"
    server_port: int = 0
    server_port_range: Optional[Tuple[int, int]] = None

    def to_public_dict(self) -> Dict[str, Any]:
        return {
            "repo_root": str(self.repo_root),
            "config_path": str(self.config_path),
            "db_path": str(self.db_path),
            "whitelist_path": str(self.whitelist_path),
            "log_dir": str(self.log_dir),
            "drives": self.drives,
            "include_removable": self.include_removable,
            "include_network": self.include_network,
            "include_hidden": self.include_hidden,
            "include_system": self.include_system,
            "log_level": self.log_level,
            "server_port": self.server_port,
            "server_port_range": list(self.server_port_range) if self.server_port_range else None,
        }


def _resolve(base: Path, value: str) -> Path:
    p = Path(os.path.expandvars(os.path.expanduser(value)))
    return p if p.is_absolute() else (base / p)


def parse_server_config(raw: Dict[str, Any]) -> Tuple[int, Optional[Tuple[int, int]]]:
    """Validate and return the ``server`` port mapping from raw config data."""
    server_raw = raw.get("server", {})
    if server_raw is None:
        server_raw = {}
    if not isinstance(server_raw, dict):
        raise ValueError("配置 server 必须是一个 JSON 对象")
    try:
        server_port = int(server_raw.get("port", 0))
    except (TypeError, ValueError):
        raise ValueError("配置 server.port 必须是 0–65535 的整数")
    if not (0 <= server_port <= 65535):
        raise ValueError("配置 server.port 必须是 0–65535 的整数")
    server_port_range: Optional[Tuple[int, int]] = None
    range_raw = server_raw.get("port_range")
    if range_raw is not None:
        if (
            not isinstance(range_raw, (list, tuple))
            or len(range_raw) != 2
        ):
            raise ValueError("配置 server.port_range 必须是 [起始端口, 结束端口]")
        try:
            lo, hi = int(range_raw[0]), int(range_raw[1])
        except (TypeError, ValueError):
            raise ValueError("配置 server.port_range 必须是整数范围")
        if not (1 <= lo <= hi <= 65535):
            raise ValueError("配置 server.port_range 必须满足 1 <= 起始 <= 结束 <= 65535")
        if server_port != 0 and not (lo <= server_port <= hi):
            raise ValueError("配置 server.port 必须在 server.port_range 内，或将 server.port 设为 0")
        server_port_range = (lo, hi)
    return server_port, server_port_range


def load_local_server_mapping(repo_root: Path) -> Tuple[int, Optional[Tuple[int, int]]]:
    """Read the machine-private ``server`` mapping only.

    Auxiliary modes (the demo sandbox) keep their own database, whitelist and
    log paths, but they still bind a local listening port and therefore must
    follow the same machine-local port-allocation mapping as normal mode.
    Falls back to ``(0, None)`` (OS-assigned loopback port) when no local
    ``cfg/config.json`` exists, e.g. on a fresh clone.
    """
    cfg_path = repo_root / "cfg" / "config.json"
    if not cfg_path.exists():
        return 0, None
    try:
        with open(cfg_path, "r", encoding="utf-8-sig") as handle:
            loaded = json.load(handle)
    except (OSError, ValueError) as exc:
        raise ValueError(f"读取本机端口配置失败: {cfg_path}: {exc}")
    if not isinstance(loaded, dict):
        raise ValueError(f"配置文件必须是一个 JSON 对象: {cfg_path}")
    return parse_server_config(loaded)


def load_config(
    config_path: Optional[str] = None,
    db_override: Optional[str] = None,
) -> AppConfig:
    repo_root = repo_root_from_module()
    cfg_path = Path(config_path).expanduser().resolve() if config_path else repo_root / "cfg" / "config.json"
    raw: Dict[str, Any] = {}
    if cfg_path.exists():
        with open(cfg_path, "r", encoding="utf-8-sig") as handle:
            loaded = json.load(handle)
        if not isinstance(loaded, dict):
            raise ValueError(f"配置文件必须是一个 JSON 对象: {cfg_path}")
        raw = loaded

    drives = raw.get("drives", "auto")
    if not isinstance(drives, (str, list)):
        raise ValueError("配置 drives 必须是 'auto' 或盘符/根路径数组")

    server_port, server_port_range = parse_server_config(raw)

    db_path = _resolve(repo_root, str(raw.get("database", "data/history.db")))
    if db_override:
        db_path = Path(db_override).expanduser().resolve()

    cfg = AppConfig(
        repo_root=repo_root,
        config_path=cfg_path,
        db_path=db_path,
        whitelist_path=_resolve(repo_root, str(raw.get("whitelist", "cfg/whitelist.txt"))),
        log_dir=_resolve(repo_root, str(raw.get("log_dir", "logs"))),
        drives=drives,
        include_removable=bool(raw.get("include_removable", False)),
        include_network=bool(raw.get("include_network", False)),
        include_hidden=bool(raw.get("include_hidden", False)),
        include_system=bool(raw.get("include_system", False)),
        log_level=str(raw.get("log_level", "INFO")).upper(),
        server_port=server_port,
        server_port_range=server_port_range,
    )
    return cfg
