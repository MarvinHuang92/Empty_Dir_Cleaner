"""Local browser GUI for the empty-directory tool.

The server binds to 127.0.0.1 only, serves three static files, exposes a small
JSON API, and uses a per-launch CSRF token. It is deliberately single-threaded
so all SQLite/history access happens on one request at a time.
"""

from __future__ import annotations

import hmac
import json
import logging
import secrets
import sys
import threading
import webbrowser
from dataclasses import dataclass, field
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import urlparse

from . import __version__
from .actions import perform_delete, perform_keep, perform_whitelist
from .attribution import AttributionEngine, CONFIDENCE_LABELS
from .config import AppConfig
from .history import History
from .models import Candidate, ScanResult
from .policy import delete_block_reasons, source_is_known
from .reporting import (
    DECISION_LABELS,
    STATE_LABELS,
    alert_to_dict,
    candidate_to_dict,
)
from .scanner import ScanOptions, Scanner, resolve_roots
from .util import format_local, format_stored_local, normalize_path, parse_json
from .whitelist import Whitelist
from .winfs import is_admin


WEB_DIR = Path(__file__).resolve().parent / "web"
MAX_BODY = 64 * 1024


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class PortAllocationError(Exception):
    """The configured local port/range could not be bound."""


@dataclass
class ActiveScan:
    result: ScanResult
    options: ScanOptions
    roots: List[str]
    deleted: List[str] = field(default_factory=list)


@dataclass
class GuiContext:
    config: AppConfig
    history: History
    whitelist: Whitelist
    engine: AttributionEngine
    logger: logging.Logger
    token: str
    sandbox: bool = False
    demo: bool = False
    roots_override: Optional[List[str]] = None
    active: Optional[ActiveScan] = None


def _source_from_row(row: Any) -> Dict[str, Any]:
    confidence = str(row["attribution_confidence"] or "unknown")
    return {
        "source": row["attribution_source"] or "未确定",
        "confidence": confidence,
        "confidence_label": CONFIDENCE_LABELS.get(confidence, confidence),
        "evidence": row["attribution_evidence"] or "",
        "kind": row["attribution_kind"] or "unknown",
    }


def history_record_to_dict(row: Any) -> Dict[str, Any]:
    ads = parse_json(row["last_ads_json"], [])
    source = _source_from_row(row)
    is_known = source_is_known(source["confidence"])
    return {
        "id": int(row["id"]),
        "path": row["path"],
        "volume_label": row["volume_label"] or "",
        "volume_serial": row["volume_serial"] or "",
        "first_seen_at": row["first_seen_at"],
        "first_seen_local": format_stored_local(row["first_seen_at"]),
        "last_checked_at": row["last_checked_at"],
        "last_checked_local": format_stored_local(row["last_checked_at"]),
        "last_state": row["last_state"],
        "state_label": STATE_LABELS.get(row["last_state"], row["last_state"] or "未知"),
        "last_decision": row["last_decision"],
        "decision_label": DECISION_LABELS.get(row["last_decision"], row["last_decision"] or "未决定"),
        "last_decision_at": row["last_decision_at"],
        "last_deleted_at": row["last_deleted_at"],
        "last_file_id": row["last_file_id"] or "",
        "last_creation_epoch": row["last_creation_epoch"],
        "last_creation_local": format_local(row["last_creation_epoch"]),
        "last_write_epoch": row["last_write_epoch"],
        "last_write_local": format_local(row["last_write_epoch"]),
        "last_owner": row["last_owner"] or "",
        "last_attrs": row["last_attrs"],
        "last_ads": ads if isinstance(ads, list) else [],
        "deletion_count": int(row["deletion_count"] or 0),
        "recreation_count": int(row["recreation_count"] or 0),
        "source": source,
        "notes": row["notes"] or "",
        "is_known_source": is_known,
        "is_deletable_source": bool(is_known and not ads),
    }


def _candidate_view(ctx: GuiContext, candidate: Candidate) -> Dict[str, Any]:
    data = candidate_to_dict(candidate)
    row = ctx.history.get_directory(candidate.directory_id)
    confidence = candidate.source.confidence
    notes = ""
    if row is not None:
        source = _source_from_row(row)
        confidence = source["confidence"]
        notes = row["notes"] or ""
        data["source"] = source
    data["notes"] = notes
    blockers = delete_block_reasons(has_ads=candidate.has_ads, confidence=confidence)
    data["deletable_by_tool"] = not blockers
    data["delete_block_reasons"] = blockers
    # Keep alert payloads deterministic even if an older caller omitted a path.
    for alert in data.get("alerts", []):
        alert["path"] = candidate.path
    return data


def _scan_view(ctx: GuiContext) -> Optional[Dict[str, Any]]:
    active = ctx.active
    if active is None:
        return None
    result = active.result
    candidates = [_candidate_view(ctx, candidate) for candidate in result.candidates]
    return {
        "scan_id": result.scan_id,
        "roots": list(result.roots),
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "options": active.options.public_dict(),
        "summary": {
            "scanned_children": result.scanned_children,
            "candidates": len(candidates),
            "alerts": len(result.alerts) + sum(len(c.get("alerts", [])) for c in candidates),
            "kept": len(result.kept),
            "whitelisted": len(result.whitelisted),
            "filtered_empty": len(result.filtered_empty),
            "errors": len(result.errors),
            "deleted": len(active.deleted),
        },
        "candidates": candidates,
        "alerts": [alert_to_dict(alert) for alert in result.alerts],
        "kept": list(result.kept),
        "whitelisted": list(result.whitelisted),
        "filtered_empty": list(result.filtered_empty),
        "deleted": list(active.deleted),
        "errors": list(result.errors),
    }


def _state_payload(ctx: GuiContext) -> Dict[str, Any]:
    history_count = len(ctx.history.list_directories())
    whitelist_count = len(ctx.whitelist.entries())
    return {
        "ok": True,
        "version": __version__,
        "is_admin": bool(is_admin()),
        "demo": bool(ctx.demo),
        "csrf_token": ctx.token,
        "defaults": {
            "include_hidden": ctx.config.include_hidden,
            "include_system": ctx.config.include_system,
            "include_removable": ctx.config.include_removable,
            "include_network": ctx.config.include_network,
            "reconsider": False,
        },
        "counts": {"history": history_count, "whitelist": whitelist_count},
        "paths": {
            "db": str(ctx.config.db_path),
            "whitelist": str(ctx.config.whitelist_path),
        },
        "safety": {
            "known_source_required": True,
            "ads_not_deletable": True,
            "svi_protected": True,
        },
    }


def _require_admin(ctx: GuiContext) -> None:
    if ctx.sandbox:
        return
    if not is_admin():
        raise ApiError(
            403,
            "扫描与删除需要管理员权限。请从 start.bat 启动（会请求管理员权限）；演示沙箱除外。",
        )


def _candidate_by_id(ctx: GuiContext, directory_id: int) -> Candidate:
    if ctx.active is None:
        raise ApiError(409, "请先扫描，再进行复核操作。")
    for candidate in ctx.active.result.candidates:
        if candidate.directory_id == directory_id:
            return candidate
    raise ApiError(404, "该目录不在当前候选列表中（它可能已被处理或重建）；请重新扫描。")


def _remove_candidate(ctx: GuiContext, directory_id: int) -> None:
    assert ctx.active is not None
    ctx.active.result.candidates = [
        candidate for candidate in ctx.active.result.candidates if candidate.directory_id != directory_id
    ]


def _append_unique(items: List[str], value: str) -> None:
    if value not in items:
        items.append(value)


def _scan_options_from_payload(ctx: GuiContext, payload: Dict[str, Any]) -> ScanOptions:
    return ScanOptions(
        include_hidden=bool(payload.get("include_hidden", ctx.config.include_hidden)),
        include_system=bool(payload.get("include_system", ctx.config.include_system)),
        include_removable=bool(payload.get("include_removable", ctx.config.include_removable)),
        include_network=bool(payload.get("include_network", ctx.config.include_network)),
        reconsider=bool(payload.get("reconsider", False)),
    )


class GuiHandler(BaseHTTPRequestHandler):
    server_version = f"EmptyDirCleanerGUI/{__version__}"
    protocol_version = "HTTP/1.1"
    timeout = 15

    @property
    def ctx(self) -> GuiContext:
        return self.server.context  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:
        self.ctx.logger.info("GUI " + fmt, *args)

    # ------------------------------------------------------------ transport
    def _validate_host(self) -> None:
        host = (self.headers.get("Host") or "").strip().lower()
        port = self.server.server_port
        allowed = {
            f"127.0.0.1:{port}",
            f"localhost:{port}",
            f"[::1]:{port}",
        }
        if host not in allowed:
            raise ApiError(403, "请求来源不受信任（Host 校验失败）。")

    def _check_token(self) -> None:
        provided = self.headers.get("X-CSRF-Token", "")
        if not hmac.compare_digest(provided, self.ctx.token):
            raise ApiError(403, "请求令牌无效。请刷新页面后重试。")

    def _read_json(self) -> Dict[str, Any]:
        length_header = self.headers.get("Content-Length")
        if not length_header:
            return {}
        try:
            length = int(length_header)
        except ValueError:
            raise ApiError(400, "无效的 Content-Length。")
        if length > MAX_BODY:
            raise ApiError(413, "请求体过大。")
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise ApiError(400, "请求体不是有效 JSON。")
        if not isinstance(data, dict):
            raise ApiError(400, "请求体必须是 JSON 对象。")
        return data

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, status: int, body: bytes, content_type: str) -> None:
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _handle_api_error(self, exc: ApiError) -> None:
        self._send_json(exc.status, {"ok": False, "error": exc.message})

    # --------------------------------------------------------------- GET
    def do_GET(self) -> None:  # noqa: N802
        try:
            self._validate_host()
            path = urlparse(self.path).path
            if path in {"/", "/index.html"}:
                self._serve_file("index.html", "text/html; charset=utf-8")
            elif path == "/static/style.css":
                self._serve_file("style.css", "text/css; charset=utf-8")
            elif path == "/static/app.js":
                self._serve_file("app.js", "application/javascript; charset=utf-8")
            elif path == "/favicon.ico":
                self._send_bytes(204, b"", "image/x-icon")
            elif path == "/api/state":
                self._send_json(200, _state_payload(self.ctx))
            elif path == "/api/history":
                rows = self.ctx.history.list_directories()
                records = [history_record_to_dict(row) for row in rows]
                self._send_json(200, {"ok": True, "count": len(records), "records": records})
            elif path == "/api/whitelist":
                entries = self.ctx.whitelist.entries()
                self._send_json(
                    200,
                    {"ok": True, "entries": entries, "path": str(self.ctx.config.whitelist_path)},
                )
            elif path == "/api/health":
                self._send_json(200, {"ok": True, "version": __version__})
            else:
                if path.startswith("/api/"):
                    raise ApiError(404, "接口不存在。")
                raise ApiError(404, "页面不存在。")
        except ApiError as exc:
            self._handle_api_error(exc)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:  # pragma: no cover - defensive server guard
            self.ctx.logger.exception("GUI GET failed: %s", exc)
            try:
                self._send_json(500, {"ok": False, "error": "内部错误，请查看日志。"})
            except Exception:
                pass

    def _serve_file(self, filename: str, content_type: str) -> None:
        target = WEB_DIR / filename
        if not target.is_file():
            raise ApiError(500, f"界面资源缺失：{filename}。请检查仓库文件是否完整。")
        self._send_bytes(200, target.read_bytes(), content_type)

    # --------------------------------------------------------------- POST
    def do_POST(self) -> None:  # noqa: N802
        try:
            self._validate_host()
            self._check_token()
            path = urlparse(self.path).path
            payload = self._read_json()
            if path == "/api/scan":
                self._send_json(200, self._api_scan(payload))
            elif path == "/api/annotate":
                self._send_json(200, self._api_annotate(payload))
            elif path == "/api/decision":
                self._send_json(200, self._api_decision(payload))
            elif path == "/api/delete":
                self._send_json(200, self._api_delete(payload))
            elif path == "/api/whitelist/add":
                self._send_json(200, self._api_whitelist_add(payload))
            elif path == "/api/whitelist/remove":
                self._send_json(200, self._api_whitelist_remove(payload))
            elif path == "/api/shutdown":
                self._send_json(200, {"ok": True, "message": "界面服务已退出，可以关闭页面。"})
                threading.Timer(0.2, self.server.shutdown).start()
            else:
                raise ApiError(404, "接口不存在。")
        except ApiError as exc:
            self._handle_api_error(exc)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:  # pragma: no cover - defensive server guard
            self.ctx.logger.exception("GUI POST failed: %s", exc)
            try:
                self._send_json(500, {"ok": False, "error": "内部错误，请查看日志。"})
            except Exception:
                pass

    # ------------------------------------------------------------- API
    def _api_scan(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        ctx = self.ctx
        _require_admin(ctx)
        options = _scan_options_from_payload(ctx, payload)
        if ctx.roots_override:
            roots = list(ctx.roots_override)
        else:
            try:
                roots = resolve_roots(ctx.config, options=options)
            except ValueError as exc:
                raise ApiError(400, str(exc))
        if not roots:
            raise ApiError(400, "没有可扫描的根目录。")
        scanner = Scanner(
            ctx.history,
            ctx.config,
            ctx.whitelist,
            options=options,
            attribution_engine=ctx.engine,
            logger=ctx.logger,
        )
        result = scanner.scan(roots)
        ctx.active = ActiveScan(result=result, options=options, roots=roots)
        return {"ok": True, "scan": _scan_view(ctx)}

    def _api_annotate(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        ctx = self.ctx
        try:
            directory_id = int(payload.get("directory_id"))
        except (TypeError, ValueError):
            raise ApiError(400, "缺少有效的 directory_id。")
        row = ctx.history.get_directory(directory_id)
        if row is None:
            raise ApiError(404, "历史库中没有这个目录记录。")
        source = str(payload.get("source") or "").strip()
        if not source:
            raise ApiError(400, "来源不能为空。如果确实未知，请填写“未确定”。")
        confidence = str(payload.get("confidence") or "unknown")
        if confidence not in CONFIDENCE_LABELS:
            raise ApiError(400, "置信度必须是 high / medium / low / unknown。")
        evidence = str(payload.get("evidence") or "")
        notes = payload.get("notes")
        if notes is not None:
            notes = str(notes)
        if not ctx.history.annotate(
            str(row["path"]),
            source=source,
            confidence=confidence,
            evidence=evidence,
            notes=notes,
        ):
            raise ApiError(404, "历史库中的记录已不存在。")
        updated = ctx.history.get_directory(directory_id)
        if updated is None:
            raise ApiError(404, "历史库中的记录已不存在。")
        return {
            "ok": True,
            "message": "来源笔记已保存到本机历史库。",
            "record": history_record_to_dict(updated),
            "scan": _scan_view(ctx),
        }

    def _api_decision(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        ctx = self.ctx
        try:
            directory_id = int(payload.get("directory_id"))
        except (TypeError, ValueError):
            raise ApiError(400, "缺少有效的 directory_id。")
        action = str(payload.get("action") or "")
        if action not in {"keep", "whitelist"}:
            raise ApiError(400, "action 必须是 keep 或 whitelist。")
        candidate = _candidate_by_id(ctx, directory_id)
        assert ctx.active is not None
        if action == "keep":
            result = perform_keep(ctx.history, candidate, ctx.active.result.scan_id)
            if not result.ok:
                raise ApiError(400, result.message)
            _remove_candidate(ctx, directory_id)
            _append_unique(ctx.active.result.kept, candidate.path)
            ctx.history.add_scan_outcomes(ctx.active.result.scan_id, kept=1)
        else:
            result = perform_whitelist(
                ctx.history, candidate, ctx.whitelist, ctx.active.result.scan_id
            )
            if not result.ok:
                raise ApiError(400, result.message)
            _remove_candidate(ctx, directory_id)
            _append_unique(ctx.active.result.whitelisted, candidate.path)
            ctx.history.add_scan_outcomes(ctx.active.result.scan_id, whitelisted=1)
        return {"ok": True, "message": result.message, "scan": _scan_view(ctx)}

    def _api_delete(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        ctx = self.ctx
        _require_admin(ctx)
        if payload.get("confirm") is not True:
            raise ApiError(400, "必须显式确认（confirm=true）才能删除；默认不删除。")
        try:
            directory_id = int(payload.get("directory_id"))
        except (TypeError, ValueError):
            raise ApiError(400, "缺少有效的 directory_id。")
        candidate = _candidate_by_id(ctx, directory_id)
        assert ctx.active is not None
        result = perform_delete(
            ctx.history,
            candidate,
            roots=ctx.active.roots,
            whitelist=ctx.whitelist,
            options=ctx.active.options,
            scan_id=ctx.active.result.scan_id,
        )
        if not result.ok:
            raise ApiError(409, result.message)
        _remove_candidate(ctx, directory_id)
        _append_unique(ctx.active.deleted, candidate.path)
        ctx.history.add_scan_outcomes(ctx.active.result.scan_id, deleted=1)
        return {"ok": True, "message": result.message, "scan": _scan_view(ctx)}

    def _api_whitelist_add(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        value = str(payload.get("value") or "").strip()
        if not value:
            raise ApiError(400, "白名单条目不能为空。")
        try:
            added = self.ctx.whitelist.add("", raw_value=value)
        except (OSError, ValueError) as exc:
            raise ApiError(400, f"加入白名单失败：{exc}")
        entries = self.ctx.whitelist.entries()
        return {
            "ok": True,
            "added": added,
            "entries": entries,
            "message": "已加入白名单。" if added else "该条目已经存在。",
        }

    def _api_whitelist_remove(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        value = str(payload.get("value") or "").strip()
        if not value:
            raise ApiError(400, "白名单条目不能为空。")
        try:
            removed = self.ctx.whitelist.remove(value)
        except OSError as exc:
            raise ApiError(400, f"移除白名单失败：{exc}")
        entries = self.ctx.whitelist.entries()
        return {
            "ok": True,
            "removed": removed,
            "entries": entries,
            "message": "已从白名单移除。" if removed else "未找到完全相同的条目。",
        }


class GuiServer(HTTPServer):
    # Respect the local port-allocation map: do not silently share a busy port
    # with another tool (Windows SO_REUSEADDR semantics can be surprising).
    allow_reuse_address = False
    request_queue_size = 20

    def __init__(self, server_address: tuple[str, int], context: GuiContext):
        self.context = context
        self._bound = False
        super().__init__(server_address, GuiHandler)
        self._bound = True

    def server_close(self) -> None:
        try:
            super().server_close()
        finally:
            # During a failed bind, socketserver calls server_close() before
            # construction completes. Do not close the shared history then;
            # the caller may retry another port in the configured range.
            if self._bound:
                self.context.history.close()


def _port_candidates(config: AppConfig, requested: Optional[int]) -> List[int]:
    if requested is not None:
        if not (0 <= requested <= 65535):
            raise PortAllocationError("端口号必须在 0–65535 之间。")
        return [requested]
    if config.server_port_range:
        lo, hi = config.server_port_range
        preferred = config.server_port if lo <= config.server_port <= hi else lo
        return [preferred] + [port for port in range(lo, hi + 1) if port != preferred]
    if config.server_port:
        return [config.server_port]
    # Public fallback when no local port allocation is configured: let the OS
    # choose a free loopback port.
    return [0]


def create_gui_server(
    config: AppConfig,
    *,
    roots_override: Optional[Sequence[str]] = None,
    sandbox: bool = False,
    demo: bool = False,
    port: Optional[int] = None,
    logger: Optional[logging.Logger] = None,
    attribution_engine: Optional[AttributionEngine] = None,
) -> GuiServer:
    """Create a bound local-only server. Caller owns serve_forever/shutdown."""
    log = logger or logging.getLogger("emptydirs.gui")
    if sandbox and not roots_override:
        raise ValueError("sandbox 模式必须提供固定的 roots_override，不能扫描真实磁盘。")
    history = History(config.db_path)
    try:
        engine = attribution_engine if attribution_engine is not None else AttributionEngine.load()
        whitelist = Whitelist(config.whitelist_path)
        context = GuiContext(
            config=config,
            history=history,
            whitelist=whitelist,
            engine=engine,
            logger=log,
            token=secrets.token_urlsafe(24),
            sandbox=sandbox,
            demo=demo,
            roots_override=[normalize_path(p) for p in roots_override] if roots_override else None,
        )
        candidates = _port_candidates(config, port)
        last_error: Optional[OSError] = None
        for candidate in candidates:
            try:
                return GuiServer(("127.0.0.1", candidate), context)
            except OSError as exc:
                last_error = exc
                log.warning("绑定 127.0.0.1:%s 失败: %s", candidate, exc)
        if port is None and config.server_port_range:
            lo, hi = config.server_port_range
            raise PortAllocationError(
                f"本工具配置的端口区间 {lo}–{hi} 全部被占用。请停止占用该区间的程序，"
                "或按本机端口分配协议重新分配后用 start.bat -Port <端口> 指定，"
                "并更新 cfg/config.json。"
            )
        target = candidates[0] if len(candidates) == 1 else f"{candidates[0]}–{candidates[-1]}"
        raise PortAllocationError(
            f"无法绑定本地端口 {target}：{last_error}。请用 start.bat -Port <端口> "
            "指定可用端口，或检查 cfg/config.json 的 server 配置。"
        )
    except Exception:
        history.close()
        raise


def run_gui(
    config: AppConfig,
    *,
    roots_override: Optional[Sequence[str]] = None,
    sandbox: bool = False,
    demo: bool = False,
    port: Optional[int] = None,
    no_browser: bool = False,
    logger: Optional[logging.Logger] = None,
) -> int:
    from .cli import setup_logging

    log = logger or setup_logging(config, verbose=False)
    if (
        port is not None
        and port > 0
        and config.server_port_range
        and not (config.server_port_range[0] <= port <= config.server_port_range[1])
    ):
        print(
            f" [提示] 手动端口 {port} 不在配置的区间 "
            f"{config.server_port_range[0]}–{config.server_port_range[1]} 内；"
            "请确认已按本机端口分配协议获得该端口。"
        )
    try:
        server = create_gui_server(
            config,
            roots_override=roots_override,
            sandbox=sandbox,
            demo=demo,
            port=port,
            logger=log,
        )
    except PortAllocationError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        log.error("GUI 端口分配失败: %s", exc)
        return 2
    except OSError as exc:
        print(f"错误：无法启动本地界面服务：{exc}", file=sys.stderr)
        log.exception("GUI 启动失败: %s", exc)
        return 2
    url = f"http://127.0.0.1:{server.server_port}/"
    print("=" * 70)
    print(" 根目录空目录清理 — 图形界面")
    if demo:
        print(" 当前是演示沙箱：只读取临时沙箱，不会扫描真实驱动器。")
    elif not is_admin():
        print(" [提示] 当前没有管理员权限，扫描会被拒绝；请用 start.bat 启动。")
    print(f" 界面地址：{url}")
    print(" 在界面里点“退出程序”，或关闭本窗口（Ctrl+C）结束服务。")
    print("=" * 70)
    if not no_browser:
        try:
            webbrowser.open(url)
        except Exception as exc:  # pragma: no cover - depends on desktop
            log.warning("打开浏览器失败: %s", exc)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        print("\n正在退出界面服务…")
    finally:
        server.server_close()
    return 0
