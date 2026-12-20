"""HsFreezer-plus 核心库。

只依赖 Python 3 标准库，负责：
- 通过 HFComponents 的 task 文件通道（仅格式一：``<PID><标记>``）下发动作；
- 使用 ctypes 调用 Win32 API 枚举进程与顶层窗口；
- 保护系统关键进程、雪藏自身组件、HFComponents 组件与当前 MCP 服务父进程链；
- 返回结构化错误并写入审计日志。

本模块不会写入 Python 代码到 task 文件（格式二在实现层面被禁用）。
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import hashlib
import json
import math
import os
import re
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

SERVER_NAME = "hsfreezer-plus"
SERVER_VERSION = "0.1.0"

DEFAULT_HFC_DIR = Path(r"C:\Program Files\Common Files\HFComponents")
DEFAULT_FREEZER_DIR = Path(r"C:\HsFreezer")
TASK_FILE_NAME = "task"
DEFAULT_TIMEOUT_SEC = 10.0
POLL_INTERVAL_SEC = 0.05

ACTION_MARKERS: dict[str, str] = {
    "freeze": "!",
    "unfreeze": "%",
    "hide_window": "-",
    "show_window": "+",
}
ALLOWED_MARKERS = frozenset(ACTION_MARKERS.values())
_TASK_PAYLOAD_RE = re.compile(r"^[1-9][0-9]*[!%+-]\n$")

# 系统关键进程与雪藏自身进程（按可执行文件名去掉 .exe、转小写比较）。
PROTECTED_NAMES = frozenset(
    {
        "system",
        "idle",
        "system idle process",
        "[system process]",
        "registry",
        "memcompression",
        "memory compression",
        "smss",
        "csrss",
        "wininit",
        "winlogon",
        "services",
        "lsass",
        "svchost",
        "dwm",
        "explorer",
        "fontdrvhost",
        "conhost",
        "audiodg",
        "msmpeng",
        "mpdefendercoreservice",
        "nissrv",
        "sgrmbroker",
        "securityhealthservice",
        "sihost",
        "ctfmon",
        "taskhostw",
        "logonui",
        "hsfreezer",
        "hsfreezerex",
        "hsfreezermagiamove",
        "雪藏hsfreezer",
        "secure system",
        "lsaiso",
    }
)

# 顶层窗口枚举时忽略的 IME / 框架隐藏辅助窗口（按类名或标题，小写比较）。
HELPER_WINDOW_CLASSES = frozenset({"ime", "msctfime ui", "msctfime", "ttkmonitorclass"})
HELPER_WINDOW_TITLES = frozenset({"default ime", "msctfime ui", "ttkmonitorwindow"})


class HfcError(Exception):
    """结构化领域错误，最终以 MCP tool isError / JSON-RPC error 呈现。"""

    def __init__(self, code: str, message: str, details: Optional[dict[str, Any]] = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.details: dict[str, Any] = dict(details or {})

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "details": self.details}


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    ppid: int = 0
    name: str = ""
    exe: Optional[str] = None
    memory_bytes: Optional[int] = None
    has_window: bool = False
    window_visible: bool = False
    window_title: Optional[str] = None


@dataclass(frozen=True)
class WindowInfo:
    hwnd: int
    title: str
    visible: bool


def get_task_dir() -> Path:
    raw = os.environ.get("HFC_TASK_DIR")
    if raw:
        return Path(raw).expanduser()
    return DEFAULT_HFC_DIR


def get_audit_log_path() -> Path:
    raw = os.environ.get("HFC_AUDIT_LOG")
    if raw:
        return Path(raw).expanduser()
    local_app_data = os.environ.get("LOCALAPPDATA")
    base = Path(local_app_data) if local_app_data else Path.home() / "AppData" / "Local"
    return base / "HsFreezer-plus" / "audit.log"


def get_task_timeout_sec() -> float:
    raw = os.environ.get("HFC_TASK_TIMEOUT_SEC")
    if not raw:
        return DEFAULT_TIMEOUT_SEC
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return DEFAULT_TIMEOUT_SEC
    if not math.isfinite(value) or value <= 0:
        return DEFAULT_TIMEOUT_SEC
    return value


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


_WINDOWS = os.name == "nt"
if _WINDOWS:
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    try:
        _psapi = ctypes.WinDLL("psapi", use_last_error=True)
    except OSError:  # pragma: no cover - 现代 Windows 总是存在
        _psapi = None

    TH32CS_SNAPPROCESS = 0x00000002
    PROCESS_QUERY_INFORMATION = 0x0400
    PROCESS_VM_READ = 0x0010
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    _INVALID_HANDLE = ctypes.c_void_p(-1).value

    _CreateToolhelp32Snapshot = _kernel32.CreateToolhelp32Snapshot
    _CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    _CreateToolhelp32Snapshot.restype = wintypes.HANDLE

    _Process32FirstW = _kernel32.Process32FirstW
    _Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _Process32FirstW.restype = wintypes.BOOL

    _Process32NextW = _kernel32.Process32NextW
    _Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _Process32NextW.restype = wintypes.BOOL

    _CloseHandle = _kernel32.CloseHandle
    _CloseHandle.argtypes = [wintypes.HANDLE]
    _CloseHandle.restype = wintypes.BOOL

    _OpenProcess = _kernel32.OpenProcess
    _OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _OpenProcess.restype = wintypes.HANDLE

    _QueryFullProcessImageNameW = _kernel32.QueryFullProcessImageNameW
    _QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _QueryFullProcessImageNameW.restype = wintypes.BOOL

    if _psapi is not None:
        _GetProcessMemoryInfo = _psapi.GetProcessMemoryInfo
    else:  # pragma: no cover
        _GetProcessMemoryInfo = _kernel32.K32GetProcessMemoryInfo
    _GetProcessMemoryInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_PROCESS_MEMORY_COUNTERS),
        wintypes.DWORD,
    ]
    _GetProcessMemoryInfo.restype = wintypes.BOOL

    _ENUM_WINDOWS_PROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    _EnumWindows = _user32.EnumWindows
    _EnumWindows.argtypes = [_ENUM_WINDOWS_PROC, wintypes.LPARAM]
    _EnumWindows.restype = wintypes.BOOL

    _IsWindowVisible = _user32.IsWindowVisible
    _IsWindowVisible.argtypes = [wintypes.HWND]
    _IsWindowVisible.restype = wintypes.BOOL

    _GetWindowTextLengthW = _user32.GetWindowTextLengthW
    _GetWindowTextLengthW.argtypes = [wintypes.HWND]
    _GetWindowTextLengthW.restype = ctypes.c_int

    _GetWindowTextW = _user32.GetWindowTextW
    _GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    _GetWindowTextW.restype = ctypes.c_int

    _GetClassNameW = _user32.GetClassNameW
    _GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    _GetClassNameW.restype = ctypes.c_int

    _GetWindowThreadProcessId = _user32.GetWindowThreadProcessId
    _GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    _GetWindowThreadProcessId.restype = wintypes.DWORD


def _require_windows() -> None:
    if not _WINDOWS:
        raise HfcError("UNSUPPORTED_PLATFORM", "本服务仅支持 Windows")


def _base_name(name: Optional[str]) -> str:
    value = (name or "").strip().lower()
    if value.endswith(".exe"):
        value = value[:-4]
    return value


def _strip_extended_path_prefix(value: str) -> str:
    if value.startswith("\\\\?\\UNC\\"):
        return "\\\\" + value[8:]
    if value.startswith("\\\\?\\"):
        return value[4:]
    return value


def _norm_path(path: Optional[str]) -> Optional[str]:
    if not path:
        return None
    try:
        expanded = os.path.expanduser(str(path))
        absolute = os.path.abspath(expanded)
        resolved = os.path.realpath(absolute)
        cleaned = _strip_extended_path_prefix(resolved)
        return os.path.normcase(os.path.normpath(cleaned))
    except (OSError, TypeError, ValueError):
        try:
            return os.path.normcase(os.path.normpath(str(path)))
        except (TypeError, ValueError):
            return None


def _path_is_under(path: Optional[str], directory: Optional[Path | str]) -> bool:
    normalized = _norm_path(path)
    if not normalized or directory is None:
        return False
    directory_norm = _norm_path(str(directory))
    if not directory_norm:
        return False
    prefix = directory_norm.rstrip("\\/") + os.sep
    return normalized == directory_norm or normalized.startswith(prefix)


def name_protection_reason(name: Optional[str], exe: Optional[str], task_dir: Optional[Path | str] = None) -> Optional[str]:
    """仅根据名称与路径判断进程是否受保护。"""

    base = _base_name(name)
    if base in PROTECTED_NAMES or "hsfreezer" in base or "雪藏" in base:
        return f"命中系统关键进程或雪藏自身保护名单: {name}"

    protected_dirs: list[Path | str] = [DEFAULT_HFC_DIR, DEFAULT_FREEZER_DIR]
    protected_dirs.append(get_task_dir())
    if task_dir is not None:
        protected_dirs.append(Path(task_dir))
    if exe:
        for directory in protected_dirs:
            if _path_is_under(exe, directory):
                return f"HFComponents/雪藏目录或 task 目录下的进程受保护: {exe}"
    elif base in {"python", "pythonw"}:
        return f"无法确认 python/pythonw 的可执行路径，按 fail-closed 规则保护: {name}"
    return None


def current_process_ancestors(procs: Iterable[ProcessInfo]) -> set[int]:
    """返回当前进程与其父进程链 PID 集合。"""

    proc_list = list(procs)
    parent_by_pid = {p.pid: p.ppid for p in proc_list}
    self_pid = os.getpid()
    result = {self_pid}
    if self_pid in parent_by_pid:
        current = self_pid
        visited: set[int] = set()
        while current in parent_by_pid and current not in visited:
            visited.add(current)
            parent = parent_by_pid.get(current, 0)
            if parent <= 0 or parent in result:
                break
            result.add(parent)
            current = parent
    else:
        try:
            parent = os.getppid()
        except OSError:
            parent = 0
        if parent > 0:
            result.add(parent)
    return result


def protection_reason(
    pid: int,
    name: Optional[str],
    exe: Optional[str],
    protected_pids: set[int],
    task_dir: Optional[Path | str] = None,
) -> Optional[str]:
    if pid <= 4:
        return f"PID {pid} 属于 PID<=4 的系统保留进程"
    if pid in protected_pids:
        return f"PID {pid} 是本 MCP 服务进程或其父进程链成员"
    return name_protection_reason(name, exe, task_dir=task_dir)


def _window_summary(windows: list[WindowInfo]) -> tuple[bool, bool, Optional[str]]:
    visible_titles = [w.title for w in windows if w.visible and w.title]
    any_titles = [w.title for w in windows if w.title]
    has_any = bool(windows)
    has_visible = any(w.visible for w in windows)
    title = visible_titles[0] if visible_titles else (any_titles[0] if any_titles else None)
    return has_any, has_visible, title


def _is_ignored_helper_window(title: str, class_name: str) -> bool:
    return (
        (class_name or "").strip().lower() in HELPER_WINDOW_CLASSES
        or (title or "").strip().lower() in HELPER_WINDOW_TITLES
    )


def enumerate_top_windows() -> dict[int, list[WindowInfo]]:
    """枚举顶层窗口；保留可见窗口或带标题的隐藏窗口，忽略 IME/Tk 辅助窗口。"""

    _require_windows()
    result: dict[int, list[WindowInfo]] = {}

    def callback(hwnd, _lparam):  # type: ignore[no-untyped-def]
        try:
            pid_dword = wintypes.DWORD(0)
            _GetWindowThreadProcessId(hwnd, ctypes.byref(pid_dword))
            pid = int(pid_dword.value)
            if pid <= 0:
                return True
            visible = bool(_IsWindowVisible(hwnd))
            length = int(_GetWindowTextLengthW(hwnd))
            title = ""
            if length > 0:
                buffer = ctypes.create_unicode_buffer(length + 1)
                _GetWindowTextW(hwnd, buffer, length + 1)
                title = buffer.value
            class_buffer = ctypes.create_unicode_buffer(256)
            class_name = ""
            if _GetClassNameW(hwnd, class_buffer, 256) > 0:
                class_name = class_buffer.value
            if _is_ignored_helper_window(title, class_name):
                return True
            if not visible and not title:
                return True
            hwnd_value = hwnd if isinstance(hwnd, int) else int(getattr(hwnd, "value", 0) or 0)
            result.setdefault(pid, []).append(WindowInfo(hwnd=hwnd_value, title=title, visible=visible))
        except Exception:
            return True
        return True

    _EnumWindows(_ENUM_WINDOWS_PROC(callback), 0)
    return result


def get_windows_for_pid(pid: int) -> list[WindowInfo]:
    return enumerate_top_windows().get(int(pid), [])


def _snapshot_basic() -> list[tuple[int, int, str]]:
    _require_windows()
    snapshot = _CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snapshot or snapshot == _INVALID_HANDLE:
        error = ctypes.get_last_error()
        raise HfcError("PROCESS_SNAPSHOT_FAILED", f"CreateToolhelp32Snapshot 失败 (WinError={error})")
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        if not _Process32FirstW(snapshot, ctypes.byref(entry)):
            return []
        items: list[tuple[int, int, str]] = []
        while True:
            items.append((int(entry.th32ProcessID), int(entry.th32ParentProcessID), entry.szExeFile))
            if not _Process32NextW(snapshot, ctypes.byref(entry)):
                break
        return items
    finally:
        _CloseHandle(snapshot)


def _query_exe(pid: int) -> Optional[str]:
    handle = _OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        buffer = ctypes.create_unicode_buffer(32768)
        size = wintypes.DWORD(32768)
        if _QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size)):
            return buffer.value or None
        return None
    finally:
        _CloseHandle(handle)


def _query_memory(pid: int) -> Optional[int]:
    handle = _OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not handle:
        return None
    try:
        counters = _PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(_PROCESS_MEMORY_COUNTERS)
        if _GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
            return int(counters.WorkingSetSize)
        return None
    finally:
        _CloseHandle(handle)


def snapshot_processes() -> list[ProcessInfo]:
    """枚举当前全部进程并补充路径、内存与顶层窗口摘要。"""

    windows_by_pid = enumerate_top_windows()
    result: list[ProcessInfo] = []
    for pid, ppid, name in _snapshot_basic():
        exe = _query_exe(pid)
        memory = _query_memory(pid)
        has_window, window_visible, title = _window_summary(windows_by_pid.get(pid, []))
        result.append(
            ProcessInfo(
                pid=pid,
                ppid=ppid,
                name=name,
                exe=exe,
                memory_bytes=memory,
                has_window=has_window,
                window_visible=window_visible,
                window_title=title,
            )
        )
    return result


def _memory_mb(memory_bytes: Optional[int]) -> Optional[float]:
    if memory_bytes is None:
        return None
    return round(memory_bytes / (1024 * 1024), 1)


def _proc_summary(proc: ProcessInfo) -> dict[str, Any]:
    return {
        "pid": proc.pid,
        "name": proc.name,
        "exe": proc.exe,
        "has_window": proc.has_window,
        "window_visible": proc.window_visible,
        "window_title": proc.window_title,
        "memory_mb": _memory_mb(proc.memory_bytes),
        "parent_pid": proc.ppid,
    }


def _candidate_view(proc: ProcessInfo, protected_pids: set[int], task_dir: Optional[Path | str]) -> dict[str, Any]:
    reason = protection_reason(proc.pid, proc.name, proc.exe, protected_pids, task_dir)
    return {
        **_proc_summary(proc),
        "protected": bool(reason),
        "protected_reason": reason,
    }


def _name_matches(proc_name: str, query: str) -> bool:
    proc_value = (proc_name or "").strip().lower()
    query_value = query.strip().lower()
    if not proc_value or not query_value:
        return False
    if proc_value == query_value:
        return True
    return not query_value.endswith(".exe") and proc_value == f"{query_value}.exe"


def resolve_target(
    *,
    pid: Optional[int] = None,
    name: Optional[str] = None,
    procs: Optional[Iterable[ProcessInfo]] = None,
    task_dir: Optional[Path | str] = None,
    protected_pids: Optional[set[int]] = None,
) -> ProcessInfo:
    """解析目标进程：pid 需存在且未受保护；name 需全匹配且唯一。"""

    if (pid is None) == (name is None):
        raise HfcError("INVALID_ARGUMENTS", "必须且只能提供 pid 或 name 之一")
    if pid is not None:
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0 or pid > 0xFFFFFFFF:
            raise HfcError("INVALID_ARGUMENTS", "pid 必须是 1 到 4294967295 之间的整数")
        if pid <= 4:
            raise HfcError(
                "PROTECTED_PROCESS",
                f"拒绝操作 PID {pid}: PID<=4 属于系统保留进程",
                details={"pid": pid, "reason": "PID<=4 的系统保留进程"},
            )
    if name is not None:
        if not isinstance(name, str) or not name.strip():
            raise HfcError("INVALID_ARGUMENTS", "name 必须是非空字符串")
        name = name.strip()
        if len(name) > 260:
            raise HfcError("INVALID_ARGUMENTS", "name 长度不得超过 260 个字符")

    proc_list = list(procs) if procs is not None else snapshot_processes()
    if protected_pids is None:
        protected_pids = current_process_ancestors(proc_list)

    if pid is not None:
        proc = next((p for p in proc_list if p.pid == pid), None)
        if proc is None:
            raise HfcError("PROCESS_NOT_FOUND", f"未找到 PID 为 {pid} 的进程", details={"pid": pid})
        reason = protection_reason(proc.pid, proc.name, proc.exe, protected_pids, task_dir)
        if reason:
            raise HfcError(
                "PROTECTED_PROCESS",
                f"拒绝操作受保护进程 {proc.pid} ({proc.name}): {reason}",
                details={"target": _proc_summary(proc), "reason": reason},
            )
        return proc

    assert name is not None
    matches = sorted((p for p in proc_list if _name_matches(p.name, name)), key=lambda p: p.pid)
    if not matches:
        raise HfcError("PROCESS_NOT_FOUND", f"未找到进程名为 {name} 的进程", details={"name": name})

    exam_reasons = [protection_reason(p.pid, p.name, p.exe, protected_pids, task_dir) for p in matches]
    if len(matches) == 1:
        reason = exam_reasons[0]
        if reason:
            raise HfcError(
                "PROTECTED_PROCESS",
                f"拒绝操作受保护进程 {matches[0].pid} ({matches[0].name}): {reason}",
                details={"target": _proc_summary(matches[0]), "reason": reason},
            )
        return matches[0]

    candidate_views = [
        _candidate_view(p, protected_pids, task_dir)
        for p in matches
    ]
    if all(exam_reasons):
        raise HfcError(
            "PROTECTED_PROCESS",
            f"拒绝按名称操作受保护进程 {name}: 共匹配 {len(matches)} 个同名进程且全部受保护",
            details={"name": name, "candidates": candidate_views, "reason": exam_reasons[0]},
        )
    candidate_pids = [p.pid for p in matches]
    raise HfcError(
        "AMBIGUOUS_PROCESS_NAME",
        f"进程名 {name} 精确匹配到 {len(matches)} 个同名进程（PID: {', '.join(map(str, candidate_pids))}），请改用 pid 指定",
        details={"name": name, "count": len(matches), "candidates": candidate_views},
    )


def validate_marker(marker: str) -> str:
    if marker not in ALLOWED_MARKERS:
        raise HfcError("INVALID_MARKER", f"不允许的 task 标记: {marker!r}")
    return marker


def format_task_line(pid: int, marker: str) -> str:
    """构造 task 文件格式一内容；永不生成 Python 代码。"""

    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0 or pid > 0xFFFFFFFF:
        raise HfcError("INVALID_PID", f"非法 PID: {pid!r}")
    marker = validate_marker(marker)
    payload = f"{pid}{marker}\n"
    if not _TASK_PAYLOAD_RE.fullmatch(payload):
        raise HfcError("INVALID_TASK_PAYLOAD", "内部错误：生成的 task 内容不符合格式一")
    return payload


_TASK_LOCK = threading.Lock()


def submit_task(
    task_dir: Path | str,
    pid: int,
    marker: str,
    *,
    timeout_sec: Optional[float] = None,
) -> dict[str, Any]:
    """原子写入 task 文件（格式一），等待上游消费并删除，返回结构化结果。"""

    payload = format_task_line(pid, marker)
    task_path = Path(task_dir) / TASK_FILE_NAME
    if not task_path.parent.is_dir():
        raise HfcError(
            "TASK_DIR_NOT_FOUND",
            f"HFComponents task 目录不存在: {task_path.parent}",
            details={"task_dir": str(task_path.parent)},
        )
    timeout = get_task_timeout_sec() if timeout_sec is None else float(timeout_sec)
    if not math.isfinite(timeout) or timeout <= 0:
        raise HfcError("INVALID_ARGUMENTS", "timeout_sec 必须为正数")

    with _TASK_LOCK:
        if task_path.exists():
            raise HfcError(
                "TASK_ALREADY_PENDING",
                f"已存在待处理的 task 文件，拒绝覆盖: {task_path}",
                details={"task_path": str(task_path)},
            )
        tmp_path = task_path.parent / f".plus-task-{os.getpid()}-{uuid.uuid4().hex}.tmp"
        try:
            with open(tmp_path, "xb") as handle:
                handle.write(payload.encode("ascii"))
                handle.flush()
                os.fsync(handle.fileno())
            try:
                # Windows 下 os.rename 在目标存在时原子抛 FileExistsError，不会静默覆盖
                os.rename(tmp_path, task_path)
            except FileExistsError as exc:
                raise HfcError(
                    "TASK_ALREADY_PENDING",
                    f"已存在待处理的 task 文件，拒绝覆盖: {task_path}",
                    details={"task_path": str(task_path), "reason": "target_exists_at_rename"},
                ) from exc
            except PermissionError as exc:
                raise HfcError(
                    "TASK_WRITE_DENIED",
                    f"写入 task 通道被拒绝（需要目录写权限）: {task_path}",
                    details={
                        "task_path": str(task_path),
                        "task_dir": str(task_path.parent),
                        "os_error": f"{type(exc).__name__}: {exc}",
                    },
                ) from exc
            except OSError as exc:
                raise HfcError(
                    "TASK_WRITE_FAILED",
                    f"写入 task 通道失败: {task_path}",
                    details={
                        "task_path": str(task_path),
                        "task_dir": str(task_path.parent),
                        "os_error": f"{type(exc).__name__}: {exc}",
                    },
                ) from exc
        except HfcError:
            raise
        except PermissionError as exc:
            raise HfcError(
                "TASK_WRITE_DENIED",
                f"无法在 task 目录创建临时文件（需要目录写权限）: {tmp_path}",
                details={
                    "task_path": str(task_path),
                    "task_dir": str(task_path.parent),
                    "os_error": f"{type(exc).__name__}: {exc}",
                },
            ) from exc
        except OSError as exc:
            raise HfcError(
                "TASK_WRITE_FAILED",
                f"无法在 task 目录创建临时文件: {tmp_path}",
                details={
                    "task_path": str(task_path),
                    "task_dir": str(task_path.parent),
                    "os_error": f"{type(exc).__name__}: {exc}",
                },
            ) from exc
        finally:
            try:
                if tmp_path.exists():
                    tmp_path.unlink()
            except OSError:
                pass

    started = time.monotonic()
    while True:
        if not task_path.exists():
            elapsed_ms = round((time.monotonic() - started) * 1000, 1)
            return {
                "task_path": str(task_path),
                "payload": payload.rstrip("\n"),
                "pid": pid,
                "marker": marker,
                "consumed": True,
                "elapsed_ms": elapsed_ms,
            }
        elapsed = time.monotonic() - started
        if elapsed >= timeout:
            with _TASK_LOCK:
                withdrawn = False
                withdraw_error: Optional[str] = None
                existed_at_timeout = task_path.exists()
                content_matched = False
                skipped_reason: Optional[str] = None
                current_length: Optional[int] = None
                current_sha_prefix: Optional[str] = None
                if not existed_at_timeout:
                    skipped_reason = "task_not_found_at_timeout"
                else:
                    try:
                        current_content = task_path.read_bytes()
                    except FileNotFoundError:
                        skipped_reason = "task_disappeared_before_withdraw"
                    except OSError as exc:
                        skipped_reason = "task_read_failed"
                        withdraw_error = f"{type(exc).__name__}: {exc}"
                    else:
                        current_length = len(current_content)
                        current_sha_prefix = hashlib.sha256(current_content).hexdigest()[:16]
                        content_matched = current_content == payload.encode("ascii")
                        if content_matched:
                            try:
                                task_path.unlink()
                                withdrawn = not task_path.exists()
                                if not withdrawn:
                                    skipped_reason = "task_still_exists_after_unlink"
                            except FileNotFoundError:
                                skipped_reason = "task_disappeared_before_unlink"
                            except OSError as exc:
                                withdraw_error = f"{type(exc).__name__}: {exc}"
                        else:
                            skipped_reason = "task_content_changed"
                raise HfcError(
                    "TASK_NOT_CONSUMED",
                    f"task 文件在 {timeout:.2f} 秒内未被 HFComponents 消费: {task_path}",
                    details={
                        "task_path": str(task_path),
                        "task_dir": str(task_path.parent),
                        "pid": pid,
                        "marker": marker,
                        "timeout_sec": timeout,
                        "elapsed_ms": round(elapsed * 1000, 1),
                        "task_existed_at_timeout": existed_at_timeout,
                        "task_content_matched": content_matched,
                        "task_still_exists": task_path.exists(),
                        "withdrawn": withdrawn,
                        "withdraw_skipped_reason": skipped_reason,
                        "withdraw_error": withdraw_error,
                        "current_task_length": current_length,
                        "current_task_sha256_prefix": current_sha_prefix,
                        "hint": "确认 HFComponents 的 pythonw.exe（SklearnHF.pyd）正在运行，且当前用户有权限写入并删除 task 文件",
                    },
                )
        time.sleep(POLL_INTERVAL_SEC)


def probe_dir_writable(directory: Path) -> tuple[bool, Optional[str]]:
    if not directory.is_dir():
        return False, f"目录不存在: {directory}"
    probe_path = directory / f".plus-write-probe-{os.getpid()}-{uuid.uuid4().hex}.tmp"
    try:
        fd = os.open(
            str(probe_path),
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0),
        )
        try:
            os.write(fd, b"probe")
        finally:
            os.close(fd)
        return True, None
    except OSError as exc:
        return False, f"{type(exc).__name__}: {exc}"
    finally:
        try:
            if probe_path.exists():
                probe_path.unlink()
        except OSError:
            pass


def _is_hfc_process(proc: ProcessInfo, task_dir: Path) -> bool:
    if _base_name(proc.name) not in {"python", "pythonw"}:
        return False
    if not proc.exe:
        return False
    return _path_is_under(proc.exe, task_dir) or _path_is_under(proc.exe, DEFAULT_HFC_DIR)


def _is_snow_process(proc: ProcessInfo) -> bool:
    base = _base_name(proc.name)
    return base in PROTECTED_NAMES and ("hsfreezer" in base or "雪藏" in base)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class FreezerService:
    """MCP 工具的服务实现，持有本次会话的冻结跟踪与审计路径。"""

    def __init__(
        self,
        *,
        task_dir: Optional[Path | str] = None,
        audit_log: Optional[Path | str] = None,
        timeout_sec: Optional[float] = None,
    ):
        self._task_dir = Path(task_dir) if task_dir is not None else None
        self._audit_log = Path(audit_log) if audit_log is not None else None
        self._timeout_sec = timeout_sec
        self._tracked: dict[int, dict[str, Any]] = {}
        self._lock = threading.RLock()

    @property
    def task_dir(self) -> Path:
        return self._task_dir if self._task_dir is not None else get_task_dir()

    @property
    def audit_log(self) -> Path:
        return self._audit_log if self._audit_log is not None else get_audit_log_path()

    @property
    def timeout_sec(self) -> float:
        return self._timeout_sec if self._timeout_sec is not None else get_task_timeout_sec()

    def _audit(
        self,
        action: str,
        target_pid: Optional[int],
        target_name: Optional[str],
        result: str,
        code: str,
        message: str,
        extra: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        record: dict[str, Any] = {
            "time": _utc_now_iso(),
            "action": action,
            "target_pid": target_pid,
            "target_name": target_name,
            "result": result,
            "code": code,
            "message": message,
        }
        if extra:
            record.update(extra)
        path = self.audit_log
        audit_norm = _norm_path(str(path))
        task_file_path = self.task_dir / TASK_FILE_NAME
        task_norm = _norm_path(str(task_file_path))
        if audit_norm and task_norm and audit_norm == task_norm:
            raise HfcError(
                "AUDIT_LOG_FAILED",
                f"审计日志路径与 HFComponents task 文件冲突，拒绝写入: {path}",
                details={
                    "audit_log": str(path),
                    "task_path": str(task_file_path),
                    "reason": "audit_log_conflicts_task_file",
                },
            )
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "a", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
        except OSError as exc:
            raise HfcError(
                "AUDIT_LOG_FAILED",
                f"审计日志写入失败: {path}",
                details={"audit_log": str(path), "os_error": f"{type(exc).__name__}: {exc}"},
            ) from exc
        return record

    def _audit_error(
        self,
        action: str,
        error: HfcError,
        target_pid: Optional[int],
        target_name: Optional[str],
        extra: Optional[dict[str, Any]] = None,
    ) -> HfcError:
        try:
            self._audit(action, target_pid, target_name, "error", error.code, error.message, extra)
        except HfcError as audit_error:
            audit_error.details = {**audit_error.details, "original_error": error.to_dict()}
            raise audit_error from error
        return error

    def _audit_success(
        self,
        action: str,
        proc: ProcessInfo,
        message: str,
        extra: Optional[dict[str, Any]] = None,
        result_payload: Optional[dict[str, Any]] = None,
    ) -> None:
        try:
            self._audit(action, proc.pid, proc.name, "success", "OK", message, extra)
        except HfcError as exc:
            if result_payload is not None:
                exc.details = {**exc.details, "operation_result": result_payload}
            raise

    def _resolve(self, pid: Optional[int], name: Optional[str], action: str) -> ProcessInfo:
        try:
            return resolve_target(pid=pid, name=name, task_dir=self.task_dir)
        except HfcError as exc:
            raise self._audit_error(action, exc, pid, name)

    def status(self) -> dict[str, Any]:
        task_dir = self.task_dir
        task_path = task_dir / TASK_FILE_NAME
        dir_exists = task_dir.is_dir()
        writable, write_error = probe_dir_writable(task_dir)
        components = {
            filename: (task_dir / filename).exists()
            for filename in ("pythonw.exe", "python.exe", "SklearnHF.pyd")
        }
        hfcomponents_installed = bool(
            dir_exists and components["pythonw.exe"] and components["SklearnHF.pyd"]
        )
        procs = snapshot_processes()
        watcher_procs = [p for p in procs if _is_hfc_process(p, task_dir)]
        snow_procs = [p for p in procs if _is_snow_process(p)]
        install_candidates = [
            DEFAULT_FREEZER_DIR / "雪藏Hsfreezer.exe",
            DEFAULT_FREEZER_DIR / "HsFreezer.exe",
        ]
        install_paths = [str(p) for p in install_candidates if p.exists()]
        hsfreezer_installed = bool(install_paths or snow_procs)
        alive_pids = {p.pid for p in procs}
        with self._lock:
            tracked = [
                {**entry, "alive": entry["pid"] in alive_pids}
                for entry in sorted(self._tracked.values(), key=lambda item: item["pid"])
            ]
        result = {
            "backend": {
                "name": "HFComponents task-file channel",
                "format": "format-1-only: 每行 '<PID><标记>'，本服务永不写入 Python 代码",
                "markers": {
                    "!": "freeze（挂起进程）",
                    "%": "unfreeze（恢复进程）",
                    "-": "hide window（隐藏窗口）",
                    "+": "show window（显示窗口）",
                },
                "format_two_python_exec": "disabled_by_design",
                "note": "上游 HFComponents pythonw 消费 task 文件后自动删除（含出错）；本服务写入同目录临时文件后以不覆盖目标的原子重命名发布 task，并等待消费确认。",
            },
            "task_dir": str(task_dir),
            "task_path": str(task_path),
            "dir_exists": dir_exists,
            "writable": writable,
            "write_error": write_error,
            "task_pending": task_path.exists(),
            "hfcomponents_installed": hfcomponents_installed,
            "components": components,
            "watcher_running": bool(watcher_procs),
            "watcher_pids": sorted(p.pid for p in watcher_procs),
            "hsfreezer_installed": hsfreezer_installed,
            "hsfreezer_install_paths": install_paths,
            "hsfreezer_processes": [
                {"pid": p.pid, "name": p.name, "exe": p.exe}
                for p in sorted(snow_procs, key=lambda item: item.pid)
            ],
            "ready_for_tasks": bool(dir_exists and writable and hfcomponents_installed and watcher_procs),
            "task_timeout_sec": self.timeout_sec,
            "audit_log": str(self.audit_log),
            "tracked_targets": tracked,
            "self_pid": os.getpid(),
        }
        try:
            self._audit(
                "hfc_status",
                None,
                None,
                "success",
                "OK",
                f"ready_for_tasks={result['ready_for_tasks']}",
                {"ready_for_tasks": result["ready_for_tasks"], "watcher_running": result["watcher_running"]},
            )
        except HfcError as exc:
            exc.details = {**exc.details, "operation_result": result}
            raise
        return result

    def list_processes(
        self,
        *,
        query: Optional[str] = None,
        limit: int = 50,
        procs: Optional[Iterable[ProcessInfo]] = None,
    ) -> dict[str, Any]:
        if query is not None and not isinstance(query, str):
            raise HfcError("INVALID_ARGUMENTS", "query 必须是字符串")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 200:
            raise HfcError("INVALID_ARGUMENTS", "limit 必须是 1 到 200 之间的整数")

        proc_list = list(procs) if procs is not None else snapshot_processes()
        protected_pids = current_process_ancestors(proc_list)
        query_value = query.strip().lower() if isinstance(query, str) else ""
        candidates: list[ProcessInfo] = []
        for proc in proc_list:
            reason = protection_reason(proc.pid, proc.name, proc.exe, protected_pids, self.task_dir)
            if reason:
                continue
            if query_value and query_value not in (proc.name or "").lower():
                continue
            candidates.append(proc)

        candidates.sort(
            key=lambda p: (
                -int(p.window_visible),
                -int(p.has_window),
                -(p.memory_bytes or 0),
                (p.name or "").lower(),
                p.pid,
            )
        )
        matched = len(candidates)
        selected = candidates[:limit]
        result = {
            "query": query,
            "limit": limit,
            "matched": matched,
            "returned": len(selected),
            "truncated": matched > len(selected),
            "processes": [_proc_summary(p) for p in selected],
        }
        try:
            self._audit(
                "list_processes",
                None,
                query_value or None,
                "success",
                "OK",
                f"matched={matched}, returned={len(selected)}",
                {"query": query, "limit": limit, "matched": matched, "returned": len(selected)},
            )
        except HfcError as exc:
            exc.details = {**exc.details, "operation_result": result}
            raise
        return result

    def _submit_marker(self, proc: ProcessInfo, marker: str) -> dict[str, Any]:
        return submit_task(self.task_dir, proc.pid, marker, timeout_sec=self.timeout_sec)

    def _do_freeze(
        self,
        proc: ProcessInfo,
        via: Optional[str] = None,
        *,
        hidden_by_mcp: Optional[bool] = None,
        window_visible: Optional[bool] = None,
    ) -> dict[str, Any]:
        try:
            task_result = self._submit_marker(proc, ACTION_MARKERS["freeze"])
        except HfcError as exc:
            raise self._audit_error(
                "freeze", exc, proc.pid, proc.name, {"via": via, "marker": ACTION_MARKERS["freeze"]}
            )
        existing = self._tracked.get(proc.pid, {})
        tracked_hidden = (
            bool(existing.get("hidden_by_mcp", False)) if hidden_by_mcp is None else bool(hidden_by_mcp)
        )
        tracked_visible = proc.window_visible if window_visible is None else bool(window_visible)
        self._tracked[proc.pid] = {
            "pid": proc.pid,
            "name": proc.name,
            "exe": proc.exe,
            "frozen_at": _utc_now_iso(),
            "hidden_by_mcp": tracked_hidden,
            "has_window": proc.has_window,
            "window_visible": tracked_visible,
            "window_title": proc.window_title,
        }
        result = {
            "target": _proc_summary(proc),
            "marker": ACTION_MARKERS["freeze"],
            "task": task_result,
            "tracked": True,
        }
        self._audit_success(
            "freeze",
            proc,
            f"已提交冻结并确认 task 被消费（{task_result['elapsed_ms']}ms）",
            {"via": via, "marker": ACTION_MARKERS["freeze"], "task_elapsed_ms": task_result["elapsed_ms"]},
            result_payload=result,
        )
        return result

    def _do_unfreeze(self, proc: ProcessInfo, via: Optional[str] = None) -> dict[str, Any]:
        try:
            task_result = self._submit_marker(proc, ACTION_MARKERS["unfreeze"])
        except HfcError as exc:
            raise self._audit_error(
                "unfreeze", exc, proc.pid, proc.name, {"via": via, "marker": ACTION_MARKERS["unfreeze"]}
            )
        was_tracked = proc.pid in self._tracked
        self._tracked.pop(proc.pid, None)
        result = {
            "target": _proc_summary(proc),
            "marker": ACTION_MARKERS["unfreeze"],
            "task": task_result,
            "was_tracked": was_tracked,
        }
        self._audit_success(
            "unfreeze",
            proc,
            f"已提交解冻并确认 task 被消费（{task_result['elapsed_ms']}ms）",
            {"via": via, "marker": ACTION_MARKERS["unfreeze"], "task_elapsed_ms": task_result["elapsed_ms"]},
            result_payload=result,
        )
        return result

    def _do_window_action(
        self,
        proc: ProcessInfo,
        action: str,
        *,
        allow_no_window: bool,
        via: Optional[str] = None,
    ) -> dict[str, Any]:
        marker = ACTION_MARKERS[action]
        verb = "隐藏" if action == "hide_window" else "显示"
        if proc.pid in self._tracked:
            tracked_entry = self._tracked[proc.pid]
            error = HfcError(
                "TARGET_FROZEN_WINDOW_UNSAFE",
                (
                    f"拒绝对已冻结进程 {proc.pid} ({proc.name}) 下发 '{marker}'："
                    "上游对已冻结窗口执行窗口操作会阻塞 HFComponents task 轮询。"
                    "请先 snow_unfreeze 或 snow_restore_all 解冻，再单独隐藏/显示窗口；"
                    "隐藏并冻结请使用 snow_hide_all（先隐藏后冻结）。"
                ),
                details={
                    "target": _proc_summary(proc),
                    "marker": marker,
                    "tracked_state": dict(tracked_entry),
                    "hint": "先 snow_unfreeze / snow_restore_all 解冻后再执行窗口操作，或使用 snow_hide_all / snow_restore_all 组合工具",
                },
            )
            raise self._audit_error(action, error, proc.pid, proc.name, {"via": via, "marker": marker})
        windows = get_windows_for_pid(proc.pid)
        if not windows:
            message = f"目标进程 {proc.pid} ({proc.name}) 没有顶层窗口，无法{verb}"
            if allow_no_window:
                skip_result = {
                    "applied": False,
                    "code": "NO_WINDOW",
                    "message": message,
                    "windows_found": 0,
                }
                try:
                    self._audit(
                        action,
                        proc.pid,
                        proc.name,
                        "skipped",
                        "NO_WINDOW",
                        message,
                        {"via": via, "marker": marker},
                    )
                except HfcError as exc:
                    exc.details = {**exc.details, "operation_result": skip_result}
                    raise
                return skip_result
            error = HfcError(
                "NO_WINDOW",
                message,
                details={"target": _proc_summary(proc), "windows_found": 0},
            )
            raise self._audit_error(action, error, proc.pid, proc.name, {"via": via, "marker": marker})
        try:
            task_result = self._submit_marker(proc, marker)
        except HfcError as exc:
            raise self._audit_error(action, exc, proc.pid, proc.name, {"via": via, "marker": marker})
        tracked = self._tracked.get(proc.pid)
        if tracked is not None:
            tracked["hidden_by_mcp"] = action == "hide_window"
        result = {
            "target": _proc_summary(proc),
            "marker": marker,
            "task": task_result,
            "applied": True,
            "windows_found": len(windows),
            "window_titles": [w.title for w in windows if w.title][:5],
        }
        self._audit_success(
            action,
            proc,
            f"已提交{verb}窗口并确认 task 被消费（{task_result['elapsed_ms']}ms）",
            {"via": via, "marker": marker, "task_elapsed_ms": task_result["elapsed_ms"]},
            result_payload=result,
        )
        return result

    def freeze(self, *, pid: Optional[int] = None, name: Optional[str] = None) -> dict[str, Any]:
        with self._lock:
            proc = self._resolve(pid, name, "freeze")
            return {"target": _proc_summary(proc), "freeze": self._do_freeze(proc)}

    def unfreeze(self, *, pid: Optional[int] = None, name: Optional[str] = None) -> dict[str, Any]:
        with self._lock:
            proc = self._resolve(pid, name, "unfreeze")
            return {"target": _proc_summary(proc), "unfreeze": self._do_unfreeze(proc)}

    def hide_window(self, *, pid: Optional[int] = None, name: Optional[str] = None) -> dict[str, Any]:
        with self._lock:
            proc = self._resolve(pid, name, "hide_window")
            return {
                "target": _proc_summary(proc),
                "hide_window": self._do_window_action(proc, "hide_window", allow_no_window=False),
            }

    def show_window(self, *, pid: Optional[int] = None, name: Optional[str] = None) -> dict[str, Any]:
        with self._lock:
            proc = self._resolve(pid, name, "show_window")
            return {
                "target": _proc_summary(proc),
                "show_window": self._do_window_action(proc, "show_window", allow_no_window=False),
            }

    def hide_all(self, *, pid: Optional[int] = None, name: Optional[str] = None) -> dict[str, Any]:
        with self._lock:
            proc = self._resolve(pid, name, "snow_hide_all")
            if proc.pid in self._tracked:
                existing = self._tracked[proc.pid]
                hidden_state = bool(existing.get("hidden_by_mcp", False))
                message = (
                    f"目标进程 {proc.pid} ({proc.name}) 已在本会话冻结；为防上游对冻结窗口调用 ShowWindow "
                    "阻塞 task 轮询，snow_hide_all 幂等跳过，未再次下发 '-' 或 '!'。"
                    "如需重新隐藏，请先 snow_unfreeze/snow_restore_all 解冻后再调用 snow_hide_all。"
                )
                skip_result = {
                    "target": _proc_summary(proc),
                    "hide_window": {
                        "applied": False,
                        "code": "ALREADY_FROZEN",
                        "message": message,
                    },
                    "freeze": {
                        "target": _proc_summary(proc),
                        "marker": None,
                        "task": None,
                        "tracked": True,
                        "skipped": True,
                        "code": "ALREADY_FROZEN",
                        "message": message,
                    },
                    "frozen": True,
                    "hidden": hidden_state,
                    "idempotent_skip": True,
                    "tracked_state": dict(existing),
                }
                try:
                    self._audit(
                        "snow_hide_all",
                        proc.pid,
                        proc.name,
                        "skipped",
                        "ALREADY_FROZEN",
                        message,
                        {"via": "snow_hide_all", "hidden_by_mcp": hidden_state},
                    )
                except HfcError as exc:
                    exc.details = {**exc.details, "operation_result": skip_result}
                    raise
                return skip_result
            hide_result = self._do_window_action(
                proc, "hide_window", allow_no_window=True, via="snow_hide_all"
            )
            hide_applied = bool(hide_result.get("applied"))
            try:
                freeze_result = self._do_freeze(
                    proc,
                    via="snow_hide_all",
                    hidden_by_mcp=hide_applied,
                    window_visible=False if hide_applied else proc.window_visible,
                )
            except HfcError as exc:
                exc.details = {**exc.details, "hide_window": hide_result}
                raise
            return {
                "target": _proc_summary(proc),
                "hide_window": hide_result,
                "freeze": freeze_result,
                "frozen": True,
                "hidden": bool(hide_result.get("applied")),
            }

    def restore_all(self, *, pid: Optional[int] = None, name: Optional[str] = None) -> dict[str, Any]:
        with self._lock:
            proc = self._resolve(pid, name, "snow_restore_all")
            unfreeze_result = self._do_unfreeze(proc, via="snow_restore_all")
            try:
                show_result = self._do_window_action(
                    proc, "show_window", allow_no_window=True, via="snow_restore_all"
                )
            except HfcError as exc:
                exc.details = {**exc.details, "unfreeze": unfreeze_result}
                raise
            return {
                "target": _proc_summary(proc),
                "unfreeze": unfreeze_result,
                "show_window": show_result,
                "restored": True,
                "window_shown": bool(show_result.get("applied")),
            }
