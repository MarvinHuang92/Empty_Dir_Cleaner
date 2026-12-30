"""Manual whitelist: full paths, name patterns, or wildcard patterns."""

from __future__ import annotations

import fnmatch
import os
from pathlib import Path
from typing import List

from .util import normalize_path


def _norm_match_text(value: str) -> str:
    return value.replace("\\", "/").casefold()


class Whitelist:
    def __init__(self, file_path: os.PathLike | str):
        self.file_path = Path(file_path)

    def entries(self) -> List[str]:
        if not self.file_path.exists():
            return []
        entries: List[str] = []
        with open(self.file_path, "r", encoding="utf-8-sig") as handle:
            for line in handle:
                item = line.strip()
                if not item or item.startswith("#"):
                    continue
                entries.append(item)
        return entries

    def matches(self, path: str) -> bool:
        norm_path = _norm_match_text(normalize_path(path))
        basename = _norm_match_text(os.path.basename(normalize_path(path)))
        for item in self.entries():
            pattern = _norm_match_text(item)
            # A bare name (no drive/path separator) matches the directory basename.
            if ":" not in pattern and "/" not in pattern:
                if fnmatch.fnmatchcase(basename, pattern):
                    return True
            else:
                if fnmatch.fnmatchcase(norm_path, pattern):
                    return True
                # Allow a whitelisted parent path to protect entries below it.
                if norm_path.startswith(pattern.rstrip("/") + "/") and not any(
                    ch in pattern for ch in "*?["
                ):
                    return True
        return False

    def add(self, path: str, raw_value: str | None = None) -> bool:
        """Append an entry; return True only if it was new."""
        value = (raw_value or normalize_path(path)).strip()
        if not value:
            raise ValueError("白名单路径不能为空")
        existing = {item.casefold() for item in self.entries()}
        if value.casefold() in existing:
            return False
        self.file_path.parent.mkdir(parents=True, exist_ok=True)
        needs_newline = False
        if self.file_path.exists() and self.file_path.stat().st_size > 0:
            with open(self.file_path, "rb") as handle:
                handle.seek(-1, os.SEEK_END)
                needs_newline = handle.read(1) not in (b"\n", b"\r")
        with open(self.file_path, "a", encoding="utf-8", newline="\n") as handle:
            if needs_newline:
                handle.write("\n")
            handle.write(value + "\n")
        return True

    def remove(self, value: str) -> bool:
        """Remove an exact raw entry (case-insensitive). Return True if removed."""
        if not self.file_path.exists():
            return False
        wanted = value.strip().casefold()
        kept: List[str] = []
        removed = False
        with open(self.file_path, "r", encoding="utf-8-sig") as handle:
            for line in handle:
                stripped = line.strip()
                if stripped and not stripped.startswith("#") and stripped.casefold() == wanted:
                    removed = True
                    continue
                kept.append(line)
        if removed:
            with open(self.file_path, "w", encoding="utf-8", newline="\n") as handle:
                handle.writelines(kept)
        return removed
