"""测试共用工具：假 watcher、假进程表与窗口表。"""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mcp_server import hfsfreezer as core  # noqa: E402


class FakeWatcher:
    """模拟 HFComponents pythonw：读取并删除 task 文件。"""

    def __init__(self, task_dir: Path | str, delay: float = 0.02):
        self.task_dir = Path(task_dir)
        self.task_file = self.task_dir / "task"
        self.payloads: list[str] = []
        self.delay = delay
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> "FakeWatcher":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                if self.task_file.exists():
                    data = self.task_file.read_text(encoding="ascii")
                    time.sleep(self.delay)
                    self.payloads.append(data)
                    try:
                        self.task_file.unlink()
                    except FileNotFoundError:
                        pass
            except OSError:
                pass
            time.sleep(0.005)


def make_fake_procs() -> list[core.ProcessInfo]:
    return [
        core.ProcessInfo(
            pid=9001,
            ppid=100,
            name="Alpha.exe",
            exe=r"C:\Games\Alpha.exe",
            memory_bytes=200 * 1024 * 1024,
            has_window=True,
            window_visible=True,
            window_title="Alpha Game",
        ),
        core.ProcessInfo(
            pid=9002,
            ppid=100,
            name="Alpha.exe",
            exe=r"C:\Games\Alpha2.exe",
            memory_bytes=50 * 1024 * 1024,
            has_window=True,
            window_visible=False,
            window_title="Alpha Hidden",
        ),
        core.ProcessInfo(
            pid=9003,
            ppid=100,
            name="Beta.exe",
            exe=r"C:\Games\Beta.exe",
            memory_bytes=80 * 1024 * 1024,
            has_window=True,
            window_visible=True,
            window_title="Beta",
        ),
        core.ProcessInfo(
            pid=9004,
            ppid=100,
            name="svchost.exe",
            exe=r"C:\Windows\System32\svchost.exe",
            memory_bytes=10 * 1024 * 1024,
        ),
        core.ProcessInfo(
            pid=9005,
            ppid=100,
            name="pythonw.exe",
            exe=r"C:\Program Files\Common Files\HFComponents\pythonw.exe",
            memory_bytes=20 * 1024 * 1024,
        ),
        core.ProcessInfo(
            pid=9006,
            ppid=100,
            name="Notepad.exe",
            exe=r"C:\Windows\System32\notepad.exe",
            memory_bytes=5 * 1024 * 1024,
            has_window=True,
            window_visible=True,
            window_title="Untitled - Notepad",
        ),
        core.ProcessInfo(
            pid=9007,
            ppid=100,
            name="Game.exe",
            exe=r"C:\Games\Game.exe",
            memory_bytes=500 * 1024 * 1024,
            has_window=True,
            window_visible=True,
            window_title="Game Window",
        ),
        core.ProcessInfo(
            pid=9008,
            ppid=100,
            name="Worker.exe",
            exe=r"C:\Tools\Worker.exe",
            memory_bytes=1 * 1024 * 1024,
        ),
        core.ProcessInfo(
            pid=9009,
            ppid=100,
            name="python.exe",
            exe=r"C:\Python311\python.exe",
            memory_bytes=30 * 1024 * 1024,
        ),
    ]


_WINDOW_TITLES = {
    9001: "Alpha Game",
    9002: "Alpha Hidden",
    9003: "Beta",
    9006: "Untitled - Notepad",
    9007: "Game Window",
}


def windows_for_pid(pid: int) -> list[core.WindowInfo]:
    title = _WINDOW_TITLES.get(pid)
    if not title:
        return []
    return [core.WindowInfo(hwnd=pid, title=title, visible=pid != 9002)]

