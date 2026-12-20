"""实机金丝雀共用工具：自建无害测试进程、心跳探针与独立 Win32 窗口可见性检查。

仅用于 tests/canary_real.py 与 tests/canary_cli_real.py；不会触碰任何已有用户进程。
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import json
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parents[1]

TARGET_SCRIPT = r'''
import sys
import time

hb_path = sys.argv[1]
want_window = "--window" in sys.argv[2:]

root = None
window_error = None
if want_window:
    try:
        import tkinter as tk
        root = tk.Tk()
        root.title("HsFreezer-plus canary test window")
        root.geometry("260x100+60+60")
        root.update()
    except Exception as exc:
        window_error = repr(exc)
        root = None

with open(hb_path, "a", buffering=1, encoding="utf-8") as handle:
    if window_error:
        handle.write(f"WINERR {window_error}\n")
        handle.flush()
    ticker = 0
    while True:
        ticker += 1
        handle.write(f"{ticker} {time.time():.3f}\n")
        handle.flush()
        if root is not None:
            try:
                root.update()
            except Exception:
                pass
        time.sleep(0.1)
'''.lstrip()


def create_target_workspace() -> tuple[Path, Path, Path]:
    import tempfile

    workdir = Path(tempfile.mkdtemp(prefix="hsfreezer-plus-canary-"))
    target_script = workdir / "target.py"
    target_script.write_text(TARGET_SCRIPT, encoding="utf-8")
    heartbeat = workdir / "heartbeat.txt"
    return workdir, target_script, heartbeat


def start_target(target_script: Path, heartbeat: Path, *, with_window: bool = True) -> subprocess.Popen:
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    args = [sys.executable, str(target_script), str(heartbeat)]
    if with_window:
        args.append("--window")
    return subprocess.Popen(
        args,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creationflags,
    )


def read_heartbeat(heartbeat: Path) -> tuple[Optional[int], Optional[str]]:
    try:
        lines = heartbeat.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return None, None
    ticker = None
    last_line = None
    for line in lines:
        parts = line.split()
        if len(parts) >= 2 and parts[0].isdigit():
            ticker = int(parts[0])
            last_line = line
    return ticker, last_line


def wait_heartbeat(heartbeat: Path, minimum: int = 2, timeout: float = 8.0) -> int:
    deadline = time.time() + timeout
    while time.time() < deadline:
        ticker, _ = read_heartbeat(heartbeat)
        if ticker is not None and ticker >= minimum:
            return ticker
        time.sleep(0.05)
    raise AssertionError(f"心跳未在 {timeout}s 内达到 {minimum}，文件: {heartbeat}")


def wait_heartbeat_advance(heartbeat: Path, previous: int, timeout: float = 6.0) -> int:
    deadline = time.time() + timeout
    while time.time() < deadline:
        ticker, _ = read_heartbeat(heartbeat)
        if ticker is not None and ticker > previous:
            return ticker
        time.sleep(0.05)
    raise AssertionError(f"心跳未在 {timeout}s 内从 {previous} 恢复递增")


_USER32 = ctypes.WinDLL("user32", use_last_error=True)
_ENUM_PROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
_USER32.EnumWindows.argtypes = [_ENUM_PROC, wintypes.LPARAM]
_USER32.EnumWindows.restype = wintypes.BOOL
_USER32.IsWindowVisible.argtypes = [wintypes.HWND]
_USER32.IsWindowVisible.restype = wintypes.BOOL
_USER32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
_USER32.GetWindowThreadProcessId.restype = wintypes.DWORD


def win32_pid_window_visibilities(pid: int) -> list[bool]:
    """独立于 mcp_server 代码的 Win32 顶层窗口可见性探针。"""

    results: list[bool] = []

    def callback(hwnd, _lparam):  # type: ignore[no-untyped-def]
        pid_value = wintypes.DWORD(0)
        _USER32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_value))
        if int(pid_value.value) == pid:
            results.append(bool(_USER32.IsWindowVisible(hwnd)))
        return True

    _USER32.EnumWindows(_ENUM_PROC(callback), 0)
    return results


def win32_pid_has_visible_window(pid: int) -> bool:
    return any(win32_pid_window_visibilities(pid))


def wait_win32_visible(pid: int, expected: bool, timeout: float = 4.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if win32_pid_has_visible_window(pid) == expected:
            return True
        time.sleep(0.05)
    return win32_pid_has_visible_window(pid) == expected


class McpStdioClient:
    def __init__(self, env: Optional[dict[str, str]] = None):
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "mcp_server.server"],
            cwd=str(ROOT),
            env=env if env is not None else dict(os.environ),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
            creationflags=creationflags,
        )
        self._lines: "queue.Queue[str]" = queue.Queue()
        self._reader = threading.Thread(target=self._read_stdout, daemon=True)
        self._reader.start()
        self._next_id = 0
        self.last_request: Optional[dict[str, Any]] = None

    def _read_stdout(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self._lines.put(line)

    def send(self, message: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(message, ensure_ascii=False) + "\n")
        self.proc.stdin.flush()

    def request(self, method: str, params: Optional[dict[str, Any]] = None, timeout: float = 25.0) -> dict[str, Any]:
        self._next_id += 1
        request_id = self._next_id
        message: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        self.last_request = message
        self.send(message)
        deadline = time.time() + timeout
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise TimeoutError(f"等待 {method} 响应超时")
            line = self._lines.get(timeout=remaining)
            response = json.loads(line)
            if response.get("id") == request_id:
                return response

    def notify(self, method: str, params: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        message: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        self.send(message)
        return message

    def close(self) -> tuple[int, str]:
        try:
            if self.proc.stdin is not None:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            returncode = self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            returncode = self.proc.wait(timeout=5)
        stderr = ""
        if self.proc.stderr is not None and not self.proc.stderr.closed:
            stderr = self.proc.stderr.read()
        for stream in (self.proc.stdout, self.proc.stderr):
            try:
                if stream is not None and not stream.closed:
                    stream.close()
            except OSError:
                pass
        return returncode, stderr


def write_evidence(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

