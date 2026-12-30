#!/usr/bin/env python3
"""Entry point for the empty-directory audit tool."""

import sys
from pathlib import Path

# Make `scripts/` importable when this file is launched by path.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from emptydirs.cli import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())
