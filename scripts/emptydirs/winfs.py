"""Thin, dependency-free Windows file-system helpers.

Only read-only metadata calls plus one non-recursive RemoveDirectory wrapper live here.
The caller is responsible for policy checks before removing anything.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF

FILE_ATTRIBUTE_READONLY = 0x1
FILE_ATTRIBUTE_HIDDEN = 0x2
FILE_ATTRIBUTE_SYSTEM = 0x4
FILE_ATTRIBUTE_DIRECTORY = 0x10
FILE_ATTRIBUTE_ARCHIVE = 0x20
FILE_ATTRIBUTE_REPARSE_POINT = 0x400

DRIVE_REMOVABLE = 2
DRIVE_FIXED = 3
DRIVE_REMOTE = 4
DRIVE_CDROM = 5
DRIVE_RAMDISK = 6

FILE_SHARE_READ = 0x1
FILE_SHARE_WRITE = 0x2
FILE_SHARE_DELETE = 0x4
OPEN_EXISTING = 3
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000

SE_FILE_OBJECT = 1
OWNER_SECURITY_INFORMATION = 0x1

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_adv = ctypes.WinDLL("advapi32", use_last_error=True)
_shell = ctypes.WinDLL("shell32", use_last_error=True)

_k32.GetFileAttributesW.argtypes = [wt.LPCWSTR]
_k32.GetFileAttributesW.restype = wt.DWORD
_k32.CreateFileW.argtypes = [
    wt.LPCWSTR,
    wt.DWORD,
    wt.DWORD,
    ctypes.c_void_p,
    wt.DWORD,
    wt.DWORD,
    wt.HANDLE,
]
_k32.CreateFileW.restype = wt.HANDLE
_k32.GetFileInformationByHandle.argtypes = [wt.HANDLE, ctypes.c_void_p]
_k32.GetFileInformationByHandle.restype = wt.BOOL
_k32.CloseHandle.argtypes = [wt.HANDLE]
_k32.CloseHandle.restype = wt.BOOL
_k32.LocalFree.argtypes = [ctypes.c_void_p]
_k32.LocalFree.restype = ctypes.c_void_p
_k32.GetDriveTypeW.argtypes = [wt.LPCWSTR]
_k32.GetDriveTypeW.restype = wt.UINT
_k32.GetVolumePathNameW.argtypes = [wt.LPCWSTR, wt.LPWSTR, wt.DWORD]
_k32.GetVolumePathNameW.restype = wt.BOOL
_k32.GetVolumeNameForVolumeMountPointW.argtypes = [wt.LPCWSTR, wt.LPWSTR, wt.DWORD]
_k32.GetVolumeNameForVolumeMountPointW.restype = wt.BOOL
_k32.GetVolumeInformationW.argtypes = [
    wt.LPCWSTR,
    wt.LPWSTR,
    wt.DWORD,
    ctypes.POINTER(wt.DWORD),
    ctypes.POINTER(wt.DWORD),
    ctypes.POINTER(wt.DWORD),
    wt.LPWSTR,
    wt.DWORD,
]
_k32.GetVolumeInformationW.restype = wt.BOOL


class _FindStreamData(ctypes.Structure):
    _fields_ = [("size", ctypes.c_longlong), ("name", ctypes.c_wchar * 296)]


_k32.FindFirstStreamW.argtypes = [wt.LPCWSTR, ctypes.c_int, ctypes.c_void_p, wt.DWORD]
_k32.FindFirstStreamW.restype = wt.HANDLE
_k32.FindNextStreamW.argtypes = [wt.HANDLE, ctypes.c_void_p]
_k32.FindNextStreamW.restype = wt.BOOL
_k32.FindClose.argtypes = [wt.HANDLE]
_k32.FindClose.restype = wt.BOOL

_adv.GetNamedSecurityInfoW.argtypes = [
    wt.LPCWSTR,
    wt.DWORD,
    wt.DWORD,
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(ctypes.c_void_p),
]
_adv.GetNamedSecurityInfoW.restype = wt.DWORD
_adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.LPWSTR)]
_adv.ConvertSidToStringSidW.restype = wt.BOOL
_adv.LookupAccountSidW.argtypes = [
    wt.LPCWSTR,
    ctypes.c_void_p,
    wt.LPWSTR,
    ctypes.POINTER(wt.DWORD),
    wt.LPWSTR,
    ctypes.POINTER(wt.DWORD),
    ctypes.POINTER(wt.DWORD),
]
_adv.LookupAccountSidW.restype = wt.BOOL

_shell.IsUserAnAdmin.argtypes = []
_shell.IsUserAnAdmin.restype = wt.BOOL


@dataclass
class VolumeInfo:
    guid: str = ""
    label: str = ""
    serial: str = ""
    fs: str = ""


@dataclass
class DirectoryObservation:
    path: str
    state: str  # empty | nonempty | missing | inaccessible | reparse | not_directory
    attrs: Optional[int] = None
    creation_epoch: Optional[float] = None
    last_write_epoch: Optional[float] = None
    file_id: Optional[str] = None
    owner: Optional[str] = None
    owner_sid: Optional[str] = None
    ads: List[Dict[str, object]] = field(default_factory=list)
    error: Optional[str] = None

    @property
    def is_empty(self) -> bool:
        return self.state == "empty"

    @property
    def is_dir_like(self) -> bool:
        return self.state in {"empty", "nonempty", "inaccessible", "reparse"}


class FileSystemError(Exception):
    pass


def is_admin() -> bool:
    try:
        return bool(_shell.IsUserAnAdmin())
    except Exception:
        return False


def get_drive_roots(include_removable: bool = False, include_network: bool = False) -> List[str]:
    """Return ready drive-letter roots. Default: local fixed disks only."""
    roots: List[str] = []
    allowed = {DRIVE_FIXED, DRIVE_RAMDISK}
    if include_removable:
        allowed.add(DRIVE_REMOVABLE)
    if include_network:
        allowed.add(DRIVE_REMOTE)
    for code in range(ord("A"), ord("Z") + 1):
        root = f"{chr(code)}:\\"
        drive_type = _k32.GetDriveTypeW(root)
        if drive_type not in allowed:
            continue
        if os.path.isdir(root):
            roots.append(root)
    return roots


def get_volume_info(path: str) -> VolumeInfo:
    mount = ctypes.create_unicode_buffer(261)
    guid_buf = ctypes.create_unicode_buffer(261)
    try:
        if not _k32.GetVolumePathNameW(path, mount, 261):
            return VolumeInfo()
        _k32.GetVolumeNameForVolumeMountPointW(mount.value, guid_buf, 261)
        label = ctypes.create_unicode_buffer(261)
        fs_name = ctypes.create_unicode_buffer(261)
        serial = wt.DWORD()
        max_len = wt.DWORD()
        flags = wt.DWORD()
        _k32.GetVolumeInformationW(
            mount.value,
            label,
            261,
            ctypes.byref(serial),
            ctypes.byref(max_len),
            ctypes.byref(flags),
            fs_name,
            261,
        )
        return VolumeInfo(
            guid=guid_buf.value or f"serial:{serial.value:08X}",
            label=label.value,
            serial=f"{serial.value:08X}",
            fs=fs_name.value,
        )
    except OSError:
        return VolumeInfo()


def _attrs_or_error(path: str) -> Tuple[Optional[int], Optional[int]]:
    """Return (attributes, error_code). attributes is None on failure."""
    attrs = _k32.GetFileAttributesW(path)
    if attrs == INVALID_FILE_ATTRIBUTES:
        return None, ctypes.get_last_error()
    return int(attrs), None


def _file_id(path: str) -> Optional[str]:
    handle = _k32.CreateFileW(
        path,
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        None,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        None,
    )
    if handle is None or handle == INVALID_HANDLE_VALUE:
        return None
    try:
        buf = (ctypes.c_byte * 52)()
        if not _k32.GetFileInformationByHandle(handle, buf):
            return None
        # BY_HANDLE_FILE_INFORMATION on x64:
        # attributes, creation, access, write, serial, size_hi, size_lo,
        # n_links, index_hi, index_lo (each DWORD; 3 FILETIME qwords).
        import struct

        values = struct.unpack("<IQQQIIIIII", bytes(buf))
        index_hi = values[8]
        index_lo = values[9]
        return f"{((index_hi << 32) | index_lo):016x}"
    except Exception:
        return None
    finally:
        _k32.CloseHandle(handle)


def _owner(path: str) -> Tuple[Optional[str], Optional[str]]:
    psid = ctypes.c_void_p()
    psd = ctypes.c_void_p()
    rc = _adv.GetNamedSecurityInfoW(
        path,
        SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION,
        ctypes.byref(psid),
        None,
        None,
        None,
        ctypes.byref(psd),
    )
    if rc != 0 or not psid.value:
        if psd.value:
            _k32.LocalFree(psd)
        return None, None
    try:
        sid_text: Optional[str] = None
        sid_ptr = wt.LPWSTR()
        if _adv.ConvertSidToStringSidW(psid, ctypes.byref(sid_ptr)) and sid_ptr.value:
            sid_text = sid_ptr.value
            _k32.LocalFree(sid_ptr)
        display: Optional[str] = None
        name = ctypes.create_unicode_buffer(257)
        domain = ctypes.create_unicode_buffer(257)
        name_len = wt.DWORD(257)
        domain_len = wt.DWORD(257)
        use = wt.DWORD()
        if _adv.LookupAccountSidW(
            None,
            psid,
            name,
            ctypes.byref(name_len),
            domain,
            ctypes.byref(domain_len),
            ctypes.byref(use),
        ):
            display = f"{domain.value}\\{name.value}" if domain.value else name.value
        return display or sid_text, sid_text
    finally:
        if psd.value:
            _k32.LocalFree(psd)


def list_ads(path: str) -> List[Dict[str, object]]:
    """Return named NTFS data streams attached to path (not the default stream)."""
    data = _FindStreamData()
    handle = _k32.FindFirstStreamW(path, 0, ctypes.byref(data), 0)
    if handle == INVALID_HANDLE_VALUE:
        return []
    streams: List[Dict[str, object]] = []
    try:
        while True:
            raw_name = data.name or ""
            suffix = ":$DATA"
            if raw_name.upper().endswith(suffix):
                base = raw_name[: -len(suffix)]
                if base.startswith(":"):
                    base = base[1:]
                if base and base not in {"$"}:
                    streams.append({"name": base, "size": int(data.size)})
            if not _k32.FindNextStreamW(handle, ctypes.byref(data)):
                break
    finally:
        _k32.FindClose(handle)
    return streams


def _has_any_entry(path: str) -> bool:
    it = os.scandir(path)
    try:
        next(it)
        return True
    except StopIteration:
        return False
    finally:
        it.close()


def has_any_entry(path: str) -> bool:
    """Public helper: True if the directory has at least one direct entry."""
    return _has_any_entry(path)


def observe_directory(path: str, include_metadata: bool = True) -> DirectoryObservation:
    """Inspect one directory without following reparse points or traversing children."""
    attrs, err = _attrs_or_error(path)
    if attrs is None:
        if err in (2, 3):
            return DirectoryObservation(path=path, state="missing", error=f"WinError {err}")
        return DirectoryObservation(path=path, state="inaccessible", error=f"WinError {err}")
    if not (attrs & FILE_ATTRIBUTE_DIRECTORY):
        return DirectoryObservation(path=path, state="not_directory", attrs=attrs)
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
        return DirectoryObservation(path=path, state="reparse", attrs=attrs)
    try:
        nonempty = _has_any_entry(path)
    except FileNotFoundError:
        return DirectoryObservation(path=path, state="missing", attrs=attrs)
    except PermissionError as exc:
        return DirectoryObservation(path=path, state="inaccessible", attrs=attrs, error=str(exc))
    except OSError as exc:
        if getattr(exc, "winerror", None) in (5, 1314):
            return DirectoryObservation(path=path, state="inaccessible", attrs=attrs, error=str(exc))
        if getattr(exc, "winerror", None) in (2, 3):
            return DirectoryObservation(path=path, state="missing", attrs=attrs, error=str(exc))
        return DirectoryObservation(path=path, state="inaccessible", attrs=attrs, error=str(exc))

    obs = DirectoryObservation(
        path=path,
        state="nonempty" if nonempty else "empty",
        attrs=attrs,
    )
    if not include_metadata:
        return obs
    try:
        st = os.stat(path, follow_symlinks=False)
        created = getattr(st, "st_birthtime", None)
        obs.creation_epoch = float(created if created is not None else st.st_ctime)
        obs.last_write_epoch = float(st.st_mtime)
    except OSError:
        pass
    obs.file_id = _file_id(path)
    obs.owner, obs.owner_sid = _owner(path)
    if obs.state == "empty":
        obs.ads = list_ads(path)
    return obs


def remove_empty_directory(path: str) -> None:
    """Non-recursive removal only. Raises OSError on failure."""
    os.rmdir(path)


def path_exists(path: str) -> bool:
    attrs, _ = _attrs_or_error(path)
    return attrs is not None
