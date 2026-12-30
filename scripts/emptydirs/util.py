"""Small shared helpers (paths, time formatting, JSON)."""

from __future__ import annotations

import json
import ntpath
import os
from datetime import datetime, timezone
from typing import Any, Optional


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    return utc_now().isoformat(timespec="seconds")


def format_local(epoch: Optional[float], fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
    if epoch is None:
        return "—"
    try:
        return datetime.fromtimestamp(epoch).astimezone().strftime(fmt)
    except (OverflowError, OSError, ValueError):
        return "—"


def format_local_iso(epoch: Optional[float]) -> str:
    if epoch is None:
        return ""
    try:
        return datetime.fromtimestamp(epoch).astimezone().isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return ""


def format_stored_local(value: Optional[str]) -> str:
    if not value:
        return "—"
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return str(value)


def normalize_path(path: str) -> str:
    """Absolute, normalized Windows path with no trailing separator (except a drive root)."""
    path = os.path.abspath(os.path.expandvars(os.path.expanduser(path)))
    path = ntpath.normpath(path)
    if len(path) > 3 and path.endswith(("\\", "/")):
        path = path.rstrip("\\/")
    if len(path) == 2 and path[1] == ":":
        path += "\\"
    # Normalize drive letter case for stable display (D:\foo).
    if len(path) >= 2 and path[1] == ":" and path[0].isalpha():
        path = path[0].upper() + path[1:]
    return path


def path_key(path: str) -> str:
    """Case-insensitive identity key for Windows paths."""
    return normalize_path(path).casefold()


def same_path(a: str, b: str) -> bool:
    return path_key(a) == path_key(b)


def is_direct_child(path: str, root: str) -> bool:
    """True when path is an immediate child directory of root (lexically)."""
    p = normalize_path(path)
    r = normalize_path(root)
    if not p.casefold().startswith(r.rstrip("\\/").casefold() + "\\"):
        return False
    remainder = p[len(r.rstrip("\\/")) + 1 :]
    return bool(remainder) and "\\" not in remainder and "/" not in remainder


def is_under_root(path: str, root: str) -> bool:
    p = normalize_path(path)
    r = normalize_path(root).rstrip("\\/")
    return p.casefold() == r.casefold() or p.casefold().startswith(r.casefold() + "\\")


def json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def parse_json(value: Optional[str], default: Any) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def read_text(path: str, encoding: str = "utf-8-sig") -> str:
    with open(path, "r", encoding=encoding, newline="") as handle:
        return handle.read()
