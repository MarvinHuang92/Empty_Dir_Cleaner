# AGENTS.md

This repository is a **public** Windows 11 tool for auditing empty directories at drive roots, recording human source notes in a local history database, and deleting only confirmed, known-source empty directories. Other machines and users may clone it.

Read `Readme.md`, `docs/设计说明.md`, and `docs/调研与归因经验.md` before architectural changes. For the optional real-time attribution design, read `docs/监控设计.md`.

## Privacy and Git policy

本项目沿用全局 AGENTS 规则（`~/.dsh/AGENTS.md`）的隐私、Git 忽略与文件结尾约定；本项目是公开仓库，`Public repository contract` 完整适用，不适用私有仓库或允许上传隐私信息的例外。 This project follows the machine-global `AGENTS.md` rules for privacy, `.gitignore`, and line endings.

如果机器上没有全局 `~/.dsh/AGENTS.md`：不要创建它，也不需要询问用户；只按本项目的约定执行（尤其见下方 `Public repository contract` 与 `Style and encoding`）。 If the global file does not exist on the machine, do not create it and do not ask the user about privacy: follow this project's own policy.

## Public repository contract (non-negotiable)

This repository is public. **Never commit anything tied to a particular machine, user, or personal filesystem.** That includes, without limitation:

- local paths/directory/file names, user names, host names, SIDs, volume/disk serial numbers, file IDs, tokens, keys, real logs, or real directory inventories;
- raw investigation evidence, screenshots of a real machine, exports from a real history database, or notes naming real local software/directories;
- any file under `cfg/` that is machine-specific, `data/`, `logs/`, `tmp/`, `evidence/`, or `*.local.*`.

All of those must remain ignored and untracked. Never use `git add -f` or equivalent to bypass `.gitignore`. Before committing, inspect `git status --short` and `git diff --cached --stat`; if in doubt, stop and ask the user.

Tracked docs and tests must use generic placeholders only. `docs/` is for sanitized, durable guidance; raw research material belongs in `tmp/` (ignored). `demo/` is the only place for concrete examples and must contain harmless, fictional, reproducible fixtures only. Do not hardcode a third-party directory name learned from one machine into public attribution rules; standard Windows directory names are allowed.

## License

This repository is released under the [MIT License](LICENSE). Only add third-party code, assets, or documentation that is MIT-compatible, and keep any required copyright/license notices. Do not remove or replace `LICENSE` or the README license section without the owner's explicit approval.

## Directory conventions

- `cfg/`: machine-private runtime configuration. Tracked templates are `cfg/config.example.json` and `cfg/whitelist.example.txt`; runtime files (`cfg/config.json`, `cfg/whitelist.txt`, `cfg/python_dir.txt`) are local-only and ignored.
- `data/`: local SQLite history (`data/history.db`), ignored.
- `logs/`: local tool logs, ignored.
- `tmp/`: ignored scratch space for local research/experiments. Raw evidence goes here, never in docs or Git.
- `demo/`: public harmless demo; `demo/run_demo.bat` launches a disposable sandbox under `tmp/demo_sandbox/`.
- `docs/`: public design, usage principles, attribution lessons, monitor design.
- `scripts/`: tool code and launchers.
- `tests/`: automated tests (temporary directories only).
- `start.bat`: primary user entry point (GUI). `demo/run_demo.bat`: optional sandbox entry.

## Commands

```powershell
# Tests
python -m unittest discover -s tests -v

# Static checks
python -m pyflakes scripts tests

# Developer CLI (read-only scan; requires admin for real disks)
python scripts\empty_dirs.py scan --json

# Run the GUI (same path as start.bat; -Demo is harmless/sandboxed, no admin needed)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\launch_gui.ps1 -NoBrowser
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\launch_gui.ps1 -Demo -NoBrowser
```

`scripts/launch_gui.ps1 -CheckOnly` configures/prints the local Python path without starting the UI.

## Safety invariants

- Do not weaken the admin check for real-disk `scan`/deletion. The demo sandbox is the only exception and must be restricted to its fixed temporary roots.
- `scan` and `/api/scan` are read-only. Deletion is reachable only through the confirmation path in `reviewer.py` / GUI `/api/delete` and finally `actions.perform_delete()`.
- Deletion uses exactly one non-recursive `os.rmdir` call in `actions.perform_delete()` after policy and filesystem revalidation. Never add recursive deletion, force deletion, automatic deletion, a "delete all" control, or an unconfirmed API path.
- Source confidence must be `high` or `medium` to allow deletion; `low`/`unknown` are visible but not deletable. The server must enforce this, not just the UI.
- Directories with named NTFS ADS are never offered for deletion and must remain blocked even if manually annotated.
- `System Volume Information` is always skipped, even with include-all; never take ownership or alter its ACL.
- Hidden and system filters are independent; a Hidden+System directory needs both (or `--include-all`).
- Inaccessible paths are not empty. Preserve `empty` / `nonempty` / `missing` / `inaccessible` / `reparse` / `not_directory` distinctions.
- Interactive review requires a real TTY and rejects piped confirmation. GUI deletion requires the modal confirmation checkbox and `confirm:true`.
- The GUI binds only to `127.0.0.1`, validates the Host header, and requires the per-launch CSRF token on every POST. Do not add CORS or network binding.
- Manual attribution (`attribution_kind='manual'`) must never be overwritten by automatic heuristics. History rows and deletion/recreation events are never deleted.
- Never test deletion against real drive roots. Use self-created temporary directories, injected input, or the demo sandbox.
- Do not add real-time system telemetry, audit-policy changes, registry/service changes, or driver installation without an explicit user decision. Monitoring is not implemented in 0.2.0; see `docs/监控设计.md`.

## Code layout

- `scripts/empty_dirs_gui.py`: GUI entry point; `scripts/launch_gui.ps1`: Python path setup/admin elevation/browser launch; `start.bat`: primary wrapper.
- `scripts/emptydirs/gui.py`: local HTTP server, CSRF/Host checks, JSON API, source-policy enforcement.
- `scripts/emptydirs/web/`: static HTML/CSS/JS for the GUI (no external CDNs/fonts/libraries).
- `scripts/emptydirs/actions.py`: keep/whitelist/delete actions and pre-delete revalidation.
- `scripts/emptydirs/policy.py`: known-source and ADS deletion gates.
- `scripts/emptydirs/winfs.py`: ctypes wrappers (File ID, volume GUID, owner, ADS, non-recursive removal).
- `scripts/emptydirs/scanner.py`: root resolution, immediate-child scan, filters, history reconciliation.
- `scripts/emptydirs/history.py`: SQLite schema and state transitions.
- `scripts/emptydirs/reviewer.py`: CLI per-item review.
- `scripts/emptydirs/attribution.py`: conservative automatic hints and registry enumeration.
- `scripts/emptydirs/reporting.py`: CLI/JSON reports.
- `scripts/emptydirs/demo_sandbox.py`: harmless demo fixture generator.
- `scripts/emptydirs/cli.py` + `scripts/empty_dirs.py`: developer CLI.
- `tests/`: all tests; standard library `unittest` only.

## Style and encoding

- Python standard library only. Keep importable on Python 3.10+; `from __future__ import annotations` is used.
- Output is Chinese. Batch files (`start.bat`, `demo/run_demo.bat`) must remain pure ASCII + CRLF, because `cmd.exe` misparses UTF-8 Chinese batch content.
- `scripts/launch_gui.ps1` is UTF-8 with BOM + CRLF for Windows PowerShell 5.1.
- `.gitattributes` and `.editorconfig` control line endings: `.bat/.cmd/.ps1` CRLF, other text LF, binaries marked. Do not fight them.
- Keep the GUI offline: no external network requests/resources.
- After code changes run tests, pyflakes, and at least a read-only scan of a temporary root or the demo sandbox. Do not run deletion tests on real root directories.
- Do not initialize/commit/push sensitive data; raw research stays in `tmp/`. No report or error output may include local machine details in tracked files.

## Ports and the local allocation protocol

- Before adding or changing any listening port or port mapping, read the **local port-allocation protocol first**. On this machine its location is recorded in the gitignored `AGENTS.local.md` (never commit that file or the absolute protocol path). If `AGENTS.local.md` or the protocol file is absent (fresh clone / another machine), fall back to the repository default mapping in `cfg/config.example.json`: loopback only, `server.port = 0` (OS-assigned free port) and no fixed range.
- Declare and use only the port range assigned to this tool in the protocol; never edit other tools' entries. If every port in the tool's range is occupied, stop and ask the user for a manual allocation; do not take over another tool's range.
- The current machine's mapping is local-only, in `cfg/config.json` under `server.port` / `server.port_range` (ignored by Git). The GUI binds `127.0.0.1` only; `start.bat -Port <n>` is the manual override. Any override must still respect the local protocol.
- When changing the local range or default port, first update the local port-allocation protocol, then the local `cfg/config.json`; never write those local values into tracked examples/docs.
