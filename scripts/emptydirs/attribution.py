"""Best-effort creator/source attribution.

Automatic hints are deliberately conservative: a matching name is not proof that
the app wrote the directory. High-confidence answers for this machine are stored
as manual annotations in the local history database.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

try:
    import winreg
except ImportError:  # pragma: no cover - the tool is Windows-only
    winreg = None  # type: ignore

from .winfs import DirectoryObservation


CONFIDENCE_LABELS = {
    "high": "高",
    "medium": "中",
    "low": "低",
    "unknown": "未知",
}

CONFIDENCE_ORDER = {"high": 3, "medium": 2, "low": 1, "unknown": 0}

_GENERIC_NAMES = {
    "temp",
    "tmp",
    "cache",
    "caches",
    "data",
    "log",
    "logs",
    "backup",
    "backups",
    "download",
    "downloads",
    "new",
    "old",
    "bin",
    "obj",
    "system volume information",
    "$recycle.bin",
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
    "users",
    "recovery",
    "perflogs",
}


@dataclass(frozen=True)
class Attribution:
    source: str
    confidence: str
    evidence: str
    kind: str = "auto"

    @property
    def confidence_label(self) -> str:
        return CONFIDENCE_LABELS.get(self.confidence, self.confidence)


@dataclass(frozen=True)
class InstalledApp:
    display_name: str
    display_version: str = ""
    publisher: str = ""
    install_location: str = ""
    install_date: str = ""
    registry_key: str = ""


_SIGNATURES: Dict[str, Attribution] = {
    "config.msi": Attribution(
        "Windows Installer（msiexec）回滚临时目录",
        "high",
        "Config.Msi 是 MSI 安装/卸载/修复时使用的回滚目录；通常为 Hidden+System，"
        "且仅 SYSTEM/Administrators 可完全控制。安装成功或异常退出后可能残留。",
        "signature",
    ),
    "msdownld.tmp": Attribution(
        "微软旧式下载/安装器临时目录（IE 安装器、DirectX 等）",
        "medium",
        "msdownld.tmp 是 Windows 上旧式微软安装器常用的下载/解包临时目录名；"
        "仅凭目录名不能确定具体是哪一个安装包。",
        "signature",
    ),
    "$recycle.bin": Attribution(
        "Windows 回收站（系统管理）",
        "high",
        "这是 Windows 回收站的卷根目录，不应手工删除。",
        "signature",
    ),
    "system volume information": Attribution(
        "Windows 系统还原/卷影副本元数据（系统管理）",
        "high",
        "System Volume Information 由 Windows 管理；本工具始终跳过它。",
        "signature",
    ),
    "found.000": Attribution(
        "chkdsk 恢复目录（系统管理）",
        "high",
        "found.000 一类目录由磁盘检查/恢复工具建立，可能包含待恢复的文件；"
        "即使为空也建议先确认，不要当作普通空目录。",
        "signature",
    ),
    "onedrivetemp": Attribution(
        "OneDrive 临时同步目录",
        "medium",
        "OneDriveTemp 是 OneDrive 在卷根创建的同步临时目录。",
        "signature",
    ),
    "$winreagent": Attribution(
        "Windows 恢复环境更新临时目录",
        "high",
        "由 Windows 更新/恢复组件创建，通常不应手工删除。",
        "signature",
    ),
    "$windows.~bt": Attribution(
        "Windows 安装/升级临时目录",
        "high",
        "由 Windows Setup 创建，可能属于正在进行的升级。",
        "signature",
    ),
    "$windows.~ws": Attribution(
        "Windows 安装/升级临时目录",
        "high",
        "由 Windows Setup 创建，可能属于正在进行的升级。",
        "signature",
    ),
    "$sysreset": Attribution(
        "Windows 重置/恢复临时目录",
        "medium",
        "由 Windows 重置或系统恢复流程创建。",
        "signature",
    ),
    "windowsapps": Attribution(
        "Microsoft Store / 应用安装目录",
        "high",
        "WindowsApps 属于 Windows 应用模型；不应手工删除。",
        "signature",
    ),
    "wpsystem": Attribution(
        "Microsoft Store 应用数据（系统管理）",
        "high",
        "WpSystem 由 Windows 用于保存 Store 应用数据。",
        "signature",
    ),
    "wudownloadcache": Attribution(
        "Windows Update 下载缓存",
        "high",
        "WUDownloadCache 是 Windows 更新下载缓存目录。",
        "signature",
    ),
    "deliveryoptimization": Attribution(
        "Windows 传递优化缓存",
        "medium",
        "DeliveryOptimization 是 Windows 传递优化（P2P 更新）使用的缓存目录。",
        "signature",
    ),
    "msocache": Attribution(
        "Microsoft Office 本地安装缓存",
        "high",
        "MSOCache 是 Office 安装缓存目录。",
        "signature",
    ),
    "$extend": Attribution(
        "NTFS 元数据目录（系统管理）",
        "high",
        "NTFS 文件系统内部使用，绝不能删除。",
        "signature",
    ),
    "perflogs": Attribution(
        "Windows 性能日志目录",
        "medium",
        "PerfLogs 是 Windows 性能日志的默认位置。",
        "signature",
    ),
    "inetpub": Attribution(
        "IIS 网站根目录（Windows 功能）",
        "high",
        "inetpub 是 Windows IIS 功能的默认网站根目录；即使当前为空，也属于系统功能目录，"
        "建议不要当作普通空目录清理。",
        "signature",
    ),
}

_FOUND_RE = re.compile(r"^found\.\d{3}$", re.IGNORECASE)


def known_signature(directory_name: str) -> Optional[Attribution]:
    name = directory_name.casefold()
    if name in _SIGNATURES:
        return _SIGNATURES[name]
    if _FOUND_RE.match(directory_name):
        return _SIGNATURES["found.000"]
    return None


def _registry_roots() -> Sequence[Tuple[int, str, str]]:
    if winreg is None:
        return []
    return [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM"),
        (
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            "HKLM\\WOW6432Node",
        ),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKCU"),
    ]


def _read_value(key, name: str) -> str:
    try:
        value, _ = winreg.QueryValueEx(key, name)
        return str(value) if value is not None else ""
    except OSError:
        return ""


def list_installed_apps() -> List[InstalledApp]:
    """Enumerate ARP uninstall entries. Failures are ignored."""
    if winreg is None:
        return []
    apps: List[InstalledApp] = []
    seen = set()
    for hive, subkey, hive_label in _registry_roots():
        try:
            root = winreg.OpenKey(hive, subkey)
        except OSError:
            continue
        try:
            index = 0
            while True:
                try:
                    child_name = winreg.EnumKey(root, index)
                except OSError:
                    break
                index += 1
                try:
                    child = winreg.OpenKey(root, child_name)
                except OSError:
                    continue
                try:
                    display_name = _read_value(child, "DisplayName").strip()
                    if not display_name:
                        continue
                    display_version = _read_value(child, "DisplayVersion").strip()
                    publisher = _read_value(child, "Publisher").strip()
                    install_location = _read_value(child, "InstallLocation").strip()
                    install_date = _read_value(child, "InstallDate").strip()
                    fingerprint = (display_name.casefold(), install_location.casefold(), display_version)
                    if fingerprint in seen:
                        continue
                    seen.add(fingerprint)
                    apps.append(
                        InstalledApp(
                            display_name=display_name,
                            display_version=display_version,
                            publisher=publisher,
                            install_location=install_location,
                            install_date=install_date,
                            registry_key=f"{hive_label}\\{subkey}\\{child_name}",
                        )
                    )
                finally:
                    winreg.CloseKey(child)
        finally:
            winreg.CloseKey(root)
    apps.sort(key=lambda app: app.display_name.casefold())
    return apps


def registry_key_for_name(directory_name: str) -> Optional[str]:
    """Return the first exact HKCU/HKLM Software subkey matching a directory name."""
    if winreg is None:
        return None
    candidates = [
        (winreg.HKEY_CURRENT_USER, rf"Software\{directory_name}", f"HKCU\\Software\\{directory_name}"),
        (winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\{directory_name}", f"HKLM\\SOFTWARE\\{directory_name}"),
        (
            winreg.HKEY_LOCAL_MACHINE,
            rf"SOFTWARE\WOW6432Node\{directory_name}",
            f"HKLM\\SOFTWARE\\WOW6432Node\\{directory_name}",
        ),
    ]
    for hive, subkey, label in candidates:
        try:
            key = winreg.OpenKey(hive, subkey)
        except OSError:
            continue
        winreg.CloseKey(key)
        return label
    return None


def owner_context(owner: Optional[str], owner_sid: Optional[str]) -> str:
    if not owner:
        return "属主未知"
    lowered = owner.casefold()
    if owner_sid == "S-1-5-18" or lowered.endswith("\\system"):
        return f"属主为 {owner}，常见于服务、更新器或安装器上下文"
    if owner_sid == "S-1-5-32-544" or lowered.endswith("\\administrators"):
        return f"属主为 {owner}，常见于提权安装/管理进程"
    return f"属主为 {owner}，常见于用户态程序"


@dataclass
class AttributionEngine:
    apps: List[InstalledApp] = field(default_factory=list)
    allow_registry: bool = False

    @classmethod
    def load(cls) -> "AttributionEngine":
        return cls(apps=list_installed_apps(), allow_registry=True)

    def _app_matches(self, directory_name: str) -> List[Tuple[int, InstalledApp, str]]:
        name = directory_name.casefold()
        if name in _GENERIC_NAMES or len(name) < 2:
            return []
        matches: List[Tuple[int, InstalledApp, str]] = []
        for app in self.apps:
            display = app.display_name.casefold().strip()
            base = ""
            if app.install_location:
                base = os.path.basename(app.install_location.rstrip("\\/")).casefold()
            if base and base == name:
                matches.append((100, app, "安装目录末级名称与目录名完全一致"))
                continue
            if display and display == name:
                matches.append((95, app, "已安装程序显示名称与目录名完全一致"))
                continue
            if display and len(display) >= 2 and display in name:
                matches.append((80, app, f"目录名包含已安装程序名“{app.display_name}”"))
                continue
            if len(name) >= 4 and name in display:
                matches.append((70, app, f"已安装程序名包含目录名“{directory_name}”"))
        matches.sort(key=lambda item: (-item[0], len(item[1].display_name)))
        # De-duplicate by display name; keep best score.
        result: List[Tuple[int, InstalledApp, str]] = []
        seen = set()
        for score, app, why in matches:
            key = app.display_name.casefold()
            if key in seen:
                continue
            seen.add(key)
            result.append((score, app, why))
        return result

    def attribute(self, directory_name: str, obs: Optional[DirectoryObservation] = None) -> Attribution:
        signature = known_signature(directory_name)
        owner_note = ""
        if obs is not None:
            owner_note = owner_context(obs.owner, obs.owner_sid)

        if signature is not None:
            evidence = signature.evidence
            if owner_note:
                evidence += f" 本目录{owner_note}。"
            return Attribution(signature.source, signature.confidence, evidence, "signature")

        matches = self._app_matches(directory_name)
        if matches:
            score, app, why = matches[0]
            version = f" {app.display_version}" if app.display_version else ""
            publisher = f"，{app.publisher}" if app.publisher else ""
            confidence = "medium" if score >= 95 else "low"
            evidence = (
                f"{why}：{app.display_name}{version}{publisher}；"
                f"安装位置 {app.install_location or '未记录'}。"
                "这只是名称/安装记录关联，尚不能证明是该程序写入了目录。"
            )
            if owner_note:
                evidence += f" 本目录{owner_note}。"
            if len(matches) > 1:
                others = "、".join(item[1].display_name for item in matches[1:4])
                evidence += f" 另有名称相近程序：{others}。"
            return Attribution(f"已安装程序：{app.display_name}", confidence, evidence, "installed_app")

        reg_key = registry_key_for_name(directory_name) if self.allow_registry else None
        if reg_key:
            evidence = f"检测到同名注册表配置项 {reg_key}；可能与同名组件有关，但也可能只是历史配置残留。"
            if owner_note:
                evidence += f" 本目录{owner_note}。"
            return Attribution("检测到同名注册表配置项", "low", evidence, "registry")

        evidence = "自动规则未找到直接关联。可在后续运行中人工标注来源与证据。"
        if owner_note:
            evidence += f" 本目录{owner_note}。"
        return Attribution("未确定", "unknown", evidence, "unknown")


def manual_attribution(source: str, confidence: str, evidence: str) -> Attribution:
    if confidence not in CONFIDENCE_LABELS:
        raise ValueError(f"无效的置信度: {confidence}")
    return Attribution(source.strip(), confidence, evidence.strip(), "manual")


def attribution_to_dict(attr: Attribution) -> Dict[str, str]:
    return {
        "source": attr.source,
        "confidence": attr.confidence,
        "confidence_label": attr.confidence_label,
        "evidence": attr.evidence,
        "kind": attr.kind,
    }
