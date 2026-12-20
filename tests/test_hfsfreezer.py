from __future__ import annotations

import ctypes
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from tests.support import ROOT, FakeWatcher, make_fake_procs, windows_for_pid

from mcp_server import hfsfreezer as core


def _read_audit(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _get_short_path(path: Path | str) -> str:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetShortPathNameW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint]
    kernel32.GetShortPathNameW.restype = ctypes.c_uint
    buffer = ctypes.create_unicode_buffer(1024)
    length = kernel32.GetShortPathNameW(str(path), buffer, 1024)
    return buffer.value if length else ""


class ProtectionTests(unittest.TestCase):
    def test_required_protected_names(self) -> None:
        names = [
            "System",
            "Idle",
            "Registry",
            "MemCompression",
            "smss.exe",
            "csrss.exe",
            "wininit.exe",
            "winlogon.exe",
            "services.exe",
            "lsass.exe",
            "svchost.exe",
            "dwm.exe",
            "explorer.exe",
            "fontdrvhost.exe",
            "conhost.exe",
            "audiodg.exe",
            "MsMpEng.exe",
            "MpDefenderCoreService.exe",
            "nissrv.exe",
            "SgrmBroker.exe",
            "SecurityHealthService.exe",
            "sihost.exe",
            "ctfmon.exe",
            "taskhostw.exe",
            "logonui.exe",
            "HsFreezer.exe",
            "HsFreezerEx.exe",
            "HsFreezerMagiaMove.exe",
            "雪藏Hsfreezer.exe",
            "System Idle Process",
        ]
        for name in names:
            with self.subTest(name=name):
                reason = core.name_protection_reason(name, r"C:\Windows\System32\whatever.exe")
                self.assertIsNotNone(reason, f"{name} 应受保护")

    def test_pid_le_4_protected(self) -> None:
        self.assertIn("PID<=4", core.protection_reason(0, "whatever.exe", r"C:\x\whatever.exe", set()) or "")
        self.assertIn("PID<=4", core.protection_reason(4, "System", None, set()) or "")

    def test_hfcomponents_python_protected_by_path_or_fail_closed(self) -> None:
        hfc_python = r"C:\Program Files\Common Files\HFComponents\pythonw.exe"
        self.assertIsNotNone(core.name_protection_reason("pythonw.exe", hfc_python))
        self.assertIsNotNone(core.name_protection_reason("python.exe", hfc_python))
        self.assertIsNotNone(core.name_protection_reason("python.exe", None))
        self.assertIsNone(core.name_protection_reason("python.exe", r"C:\Python311\python.exe"))

    def test_default_freezer_dir_protected(self) -> None:
        self.assertIsNotNone(core.name_protection_reason("Helper.exe", r"C:\HsFreezer\Helper.exe"))
        self.assertIsNotNone(
            core.name_protection_reason("Anything.exe", str(core.DEFAULT_FREEZER_DIR / "sub" / "Anything.exe"))
        )

    def test_path_normalization_relative_extended_prefix_and_short_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hfc_dir = root / "hfc-long-directory-name-for-short-path"
            hfc_dir.mkdir()
            exe = hfc_dir / "pythonw.exe"
            exe.write_bytes(b"stub")
            (hfc_dir / "SklearnHF.pyd").write_bytes(b"stub")

            self.assertTrue(core._path_is_under(str(exe), hfc_dir))
            self.assertTrue(core._path_is_under("\\\\?\\" + str(exe), hfc_dir))
            self.assertEqual(
                core._strip_extended_path_prefix("\\\\?\\UNC\\server\\share\\x"),
                "\\\\server\\share\\x",
            )

            original_cwd = os.getcwd()
            os.chdir(root)
            try:
                relative_dir = hfc_dir.name
                self.assertTrue(core._path_is_under(str(exe), relative_dir))
                self.assertIsNotNone(core.name_protection_reason("pythonw.exe", str(exe), task_dir=relative_dir))
                watcher = core.ProcessInfo(pid=9101, ppid=1, name="pythonw.exe", exe=str(exe))
                self.assertTrue(core._is_hfc_process(watcher, Path(relative_dir)))
            finally:
                os.chdir(original_cwd)

            short_dir = _get_short_path(hfc_dir)
            if short_dir and os.path.normcase(short_dir) != os.path.normcase(str(hfc_dir)):
                self.assertTrue(core._path_is_under(str(exe), short_dir))
                self.assertIsNotNone(core.name_protection_reason("pythonw.exe", str(exe), task_dir=short_dir))
            else:  # pragma: no cover - 依赖卷是否启用 8.3 短路径
                self.skipTest("当前卷未启用 8.3 短路径或短路径与长路径相同")

    def test_path_normalization_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_dir = root / "real-hfc"
            real_dir.mkdir()
            exe = real_dir / "pythonw.exe"
            exe.write_bytes(b"stub")
            link = root / "hfc-link"
            try:
                os.symlink(real_dir, link, target_is_directory=True)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"无法创建目录符号链接: {exc}")
            self.assertTrue(core._path_is_under(str(exe), link))
            self.assertIsNotNone(core.name_protection_reason("pythonw.exe", str(exe), task_dir=link))

    def test_self_and_parent_chain_protected(self) -> None:
        procs = make_fake_procs() + [
            core.ProcessInfo(
                pid=os.getpid(),
                ppid=os.getppid(),
                name=Path(sys.executable).name,
                exe=sys.executable,
            ),
            core.ProcessInfo(
                pid=os.getppid(),
                ppid=0,
                name="ParentTool.exe",
                exe=r"C:\Tools\ParentTool.exe",
            ),
        ]
        ancestors = core.current_process_ancestors(procs)
        self.assertIn(os.getpid(), ancestors)
        self.assertIn(os.getppid(), ancestors)
        self.assertIsNotNone(
            core.protection_reason(os.getpid(), Path(sys.executable).name, sys.executable, ancestors)
        )
        self.assertIsNotNone(
            core.protection_reason(os.getppid(), "ParentTool.exe", r"C:\Tools\ParentTool.exe", ancestors)
        )
        with self.assertRaises(core.HfcError) as cm:
            core.resolve_target(pid=os.getpid(), procs=procs)
        self.assertEqual(cm.exception.code, "PROTECTED_PROCESS")
        with self.assertRaises(core.HfcError) as cm2:
            core.resolve_target(pid=os.getppid(), procs=procs)
        self.assertEqual(cm2.exception.code, "PROTECTED_PROCESS")


class ResolutionTests(unittest.TestCase):
    def test_name_exact_full_match_and_unique(self) -> None:
        procs = make_fake_procs()
        self.assertEqual(core.resolve_target(name="beta", procs=procs).pid, 9003)
        self.assertEqual(core.resolve_target(name="Beta.EXE", procs=procs).pid, 9003)
        with self.assertRaises(core.HfcError) as cm:
            core.resolve_target(name="Bet", procs=procs)
        self.assertEqual(cm.exception.code, "PROCESS_NOT_FOUND")
        with self.assertRaises(core.HfcError) as cm2:
            core.resolve_target(name="Alpha", procs=procs)
        self.assertEqual(cm2.exception.code, "AMBIGUOUS_PROCESS_NAME")
        self.assertEqual(sorted(c["pid"] for c in cm2.exception.details["candidates"]), [9001, 9002])
        self.assertIn("9001", cm2.exception.message)
        self.assertIn("9002", cm2.exception.message)

    def test_protected_and_missing_by_pid_and_name(self) -> None:
        procs = make_fake_procs()
        for kwargs, code in [
            ({"pid": 9004}, "PROTECTED_PROCESS"),
            ({"pid": 9005}, "PROTECTED_PROCESS"),
            ({"pid": 4}, "PROTECTED_PROCESS"),
            ({"pid": 424242}, "PROCESS_NOT_FOUND"),
            ({"name": "svchost"}, "PROTECTED_PROCESS"),
            ({"name": "pythonw"}, "PROTECTED_PROCESS"),
            ({"name": "NoSuch.exe"}, "PROCESS_NOT_FOUND"),
        ]:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(core.HfcError) as cm:
                    core.resolve_target(procs=procs, **kwargs)
                self.assertEqual(cm.exception.code, code)
        with self.assertRaises(core.HfcError) as cm:
            core.resolve_target(procs=procs)
        self.assertEqual(cm.exception.code, "INVALID_ARGUMENTS")
        with self.assertRaises(core.HfcError) as cm:
            core.resolve_target(pid=9003, name="Beta", procs=procs)
        self.assertEqual(cm.exception.code, "INVALID_ARGUMENTS")


class TaskChannelTests(unittest.TestCase):
    def test_format_one_only_and_validation(self) -> None:
        self.assertEqual(core.format_task_line(4321, "!"), "4321!\n")
        self.assertEqual(core.format_task_line(4321, "%"), "4321%\n")
        self.assertEqual(core.format_task_line(4321, "-"), "4321-\n")
        self.assertEqual(core.format_task_line(4321, "+"), "4321+\n")
        for bad_marker in ["x", "import os", "", "!!", "!\nimport os"]:
            with self.assertRaises(core.HfcError) as cm:
                core.format_task_line(4321, bad_marker)
            self.assertEqual(cm.exception.code, "INVALID_MARKER")
        for bad_pid in [0, -1, True, "4321", 1.5, 0x100000000]:
            with self.assertRaises(core.HfcError) as cm:
                core.format_task_line(bad_pid, "!")  # type: ignore[arg-type]
            self.assertIn(cm.exception.code, {"INVALID_PID", "INVALID_ARGUMENTS"})

    def test_atomic_write_same_dir_then_watcher_consumes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            task_dir = Path(td)
            watcher = FakeWatcher(task_dir).start()
            try:
                original_rename = os.rename
                rename_calls: list[tuple[Path, Path]] = []

                def spy_rename(src, dst):
                    rename_calls.append((Path(src), Path(dst)))
                    return original_rename(src, dst)

                with mock.patch.object(core.os, "rename", side_effect=spy_rename):
                    result = core.submit_task(task_dir, 4321, "!")
                self.assertTrue(result["consumed"])
                self.assertEqual(watcher.payloads, ["4321!\n"])
                self.assertEqual(len(rename_calls), 1)
                self.assertEqual(rename_calls[0][0].parent, task_dir)
                self.assertTrue(rename_calls[0][0].name.startswith(".plus-task-"))
                self.assertEqual(rename_calls[0][1], task_dir / "task")
                self.assertFalse((task_dir / "task").exists())
                self.assertEqual([p.name for p in task_dir.iterdir() if p.name.startswith(".plus-")], [])
            finally:
                watcher.stop()

    def test_existing_task_is_not_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            task_dir = Path(td)
            task_path = task_dir / "task"
            task_path.write_text("1111!\n", encoding="ascii")
            with self.assertRaises(core.HfcError) as cm:
                core.submit_task(task_dir, 2222, "!")
            self.assertEqual(cm.exception.code, "TASK_ALREADY_PENDING")
            self.assertEqual(task_path.read_text(encoding="ascii"), "1111!\n")
            self.assertEqual([p.name for p in task_dir.iterdir() if p.name.startswith(".plus-")], [])

    def test_rename_race_maps_file_exists_and_cleans_temp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            task_dir = Path(td)
            task_path = task_dir / "task"

            def racing_rename(src, dst):
                Path(dst).write_text("7777%\n", encoding="ascii")
                raise FileExistsError(17, "File exists")

            with mock.patch.object(core.os, "rename", side_effect=racing_rename):
                with self.assertRaises(core.HfcError) as cm:
                    core.submit_task(task_dir, 1111, "!")
            self.assertEqual(cm.exception.code, "TASK_ALREADY_PENDING")
            self.assertEqual(cm.exception.details["reason"], "target_exists_at_rename")
            self.assertEqual(task_path.read_text(encoding="ascii"), "7777%\n")
            self.assertEqual([p.name for p in task_dir.iterdir() if p.name.startswith(".plus-")], [])

    def test_windows_rename_does_not_overwrite_existing_target(self) -> None:
        if os.name != "nt":
            self.skipTest("仅验证 Windows 语义")
        with tempfile.TemporaryDirectory() as td:
            task_dir = Path(td)
            src = task_dir / "src.tmp"
            dst = task_dir / "task"
            src.write_text("1111!\n", encoding="ascii")
            dst.write_text("2222%\n", encoding="ascii")
            with self.assertRaises(FileExistsError):
                os.rename(src, dst)
            self.assertEqual(dst.read_text(encoding="ascii"), "2222%\n")
            self.assertTrue(src.exists())

    def test_missing_dir_and_write_denied(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "missing"
            with self.assertRaises(core.HfcError) as cm:
                core.submit_task(missing, 1234, "!")
            self.assertEqual(cm.exception.code, "TASK_DIR_NOT_FOUND")

            with mock.patch("builtins.open", side_effect=PermissionError("denied")):
                with self.assertRaises(core.HfcError) as cm2:
                    core.submit_task(td, 1234, "!")
                self.assertEqual(cm2.exception.code, "TASK_WRITE_DENIED")
                self.assertIn("PermissionError", cm2.exception.details["os_error"])

            with mock.patch.object(core.os, "rename", side_effect=PermissionError("rename denied")):
                with self.assertRaises(core.HfcError) as cm3:
                    core.submit_task(td, 1234, "!")
                self.assertEqual(cm3.exception.code, "TASK_WRITE_DENIED")
            self.assertEqual([p.name for p in Path(td).iterdir() if p.name.startswith(".plus-")], [])
            self.assertFalse((Path(td) / "task").exists())

    def test_timeout_is_diagnosable_and_withdraws_task(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            task_dir = Path(td) / "hfc"
            task_dir.mkdir()
            audit = Path(td) / "audit.log"
            service = core.FreezerService(task_dir=task_dir, audit_log=audit, timeout_sec=0.18)
            with mock.patch.object(core, "snapshot_processes", return_value=make_fake_procs()):
                with self.assertRaises(core.HfcError) as cm:
                    service.freeze(pid=9003)
            self.assertEqual(cm.exception.code, "TASK_NOT_CONSUMED")
            details = cm.exception.details
            self.assertFalse(details["task_still_exists"])
            self.assertTrue(details["withdrawn"])
            self.assertTrue(details["task_content_matched"])
            self.assertIsNone(details["withdraw_skipped_reason"])
            self.assertEqual(details["marker"], "!")
            self.assertEqual(details["pid"], 9003)
            self.assertIn("hint", details)
            self.assertFalse((task_dir / "task").exists())
            self.assertEqual([p.name for p in task_dir.iterdir() if p.name.startswith(".plus-")], [])
            records = _read_audit(audit)
            self.assertEqual(records[-1]["action"], "freeze")
            self.assertEqual(records[-1]["result"], "error")
            self.assertEqual(records[-1]["code"], "TASK_NOT_CONSUMED")
            self.assertEqual(records[-1]["target_pid"], 9003)
            self.assertEqual(records[-1]["target_name"], "Beta.exe")

    def test_concurrent_submit_does_not_overwrite_pending_task(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            task_dir = Path(td)
            task_path = task_dir / "task"
            first_result: dict[str, object] = {}

            def first_submit() -> None:
                try:
                    core.submit_task(task_dir, 1111, "!", timeout_sec=0.5)
                except BaseException as exc:  # noqa: BLE001
                    first_result["error"] = exc

            thread = threading.Thread(target=first_submit)
            thread.start()
            try:
                deadline = time.time() + 2.0
                while time.time() < deadline:
                    if task_path.exists():
                        break
                    time.sleep(0.005)
                self.assertTrue(task_path.exists())
                self.assertEqual(task_path.read_text(encoding="ascii"), "1111!\n")

                with self.assertRaises(core.HfcError) as concurrent:
                    core.submit_task(task_dir, 2222, "%", timeout_sec=0.5)
                self.assertEqual(concurrent.exception.code, "TASK_ALREADY_PENDING")
                self.assertEqual(task_path.read_text(encoding="ascii"), "1111!\n")

                thread.join(timeout=3.0)
                self.assertFalse(thread.is_alive())
                first_error = first_result.get("error")
                self.assertIsInstance(first_error, core.HfcError)
                assert isinstance(first_error, core.HfcError)
                self.assertEqual(first_error.code, "TASK_NOT_CONSUMED")
                self.assertTrue(first_error.details["withdrawn"])
                self.assertFalse(task_path.exists())
            finally:
                thread.join(timeout=1.0)
                if task_path.exists():
                    task_path.unlink()

    def test_timeout_does_not_delete_task_with_changed_content(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            task_dir = Path(td)
            task_path = task_dir / "task"
            result: dict[str, object] = {}

            def submit() -> None:
                try:
                    core.submit_task(task_dir, 1111, "!", timeout_sec=0.5)
                except BaseException as exc:  # noqa: BLE001
                    result["error"] = exc

            thread = threading.Thread(target=submit)
            thread.start()
            try:
                deadline = time.time() + 2.0
                while time.time() < deadline:
                    if task_path.exists() and task_path.read_text(encoding="ascii") == "1111!\n":
                        break
                    time.sleep(0.005)
                self.assertEqual(task_path.read_text(encoding="ascii"), "1111!\n")
                task_path.write_text("2222%\n", encoding="ascii")
                thread.join(timeout=3.0)
                self.assertFalse(thread.is_alive())
                error = result.get("error")
                self.assertIsInstance(error, core.HfcError)
                assert isinstance(error, core.HfcError)
                self.assertEqual(error.code, "TASK_NOT_CONSUMED")
                self.assertTrue(error.details["task_existed_at_timeout"])
                self.assertFalse(error.details["task_content_matched"])
                self.assertFalse(error.details["withdrawn"])
                self.assertEqual(error.details["withdraw_skipped_reason"], "task_content_changed")
                self.assertTrue(error.details["task_still_exists"])
                self.assertEqual(task_path.read_text(encoding="ascii"), "2222%\n")
            finally:
                thread.join(timeout=1.0)
                if task_path.exists():
                    task_path.unlink()

    def test_env_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {}, clear=True):
                self.assertEqual(core.get_task_dir(), core.DEFAULT_HFC_DIR)
                self.assertEqual(core.get_task_timeout_sec(), core.DEFAULT_TIMEOUT_SEC)
            local = Path(td) / "LocalAppData"
            with mock.patch.dict(os.environ, {"LOCALAPPDATA": str(local)}, clear=True):
                self.assertEqual(core.get_audit_log_path(), local / "HsFreezer-plus" / "audit.log")
            with mock.patch.dict(
                os.environ,
                {
                    "HFC_TASK_DIR": str(Path(td) / "custom-hfc"),
                    "HFC_AUDIT_LOG": str(Path(td) / "custom-audit.log"),
                    "HFC_TASK_TIMEOUT_SEC": "0.75",
                },
                clear=True,
            ):
                self.assertEqual(core.get_task_dir(), Path(td) / "custom-hfc")
                self.assertEqual(core.get_audit_log_path(), Path(td) / "custom-audit.log")
                self.assertEqual(core.get_task_timeout_sec(), 0.75)
            with mock.patch.dict(os.environ, {"HFC_TASK_TIMEOUT_SEC": "bad"}, clear=True):
                self.assertEqual(core.get_task_timeout_sec(), core.DEFAULT_TIMEOUT_SEC)


class ServiceTests(unittest.TestCase):
    def _setup(self, timeout: float = 2.0):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        task_dir = root / "hfc"
        task_dir.mkdir()
        audit = root / "audit.log"
        watcher = FakeWatcher(task_dir).start()
        self.addCleanup(watcher.stop)
        service = core.FreezerService(task_dir=task_dir, audit_log=audit, timeout_sec=timeout)
        return root, task_dir, audit, watcher, service

    def _assert_payloads_format_one(self, payloads: list[str]) -> None:
        for payload in payloads:
            self.assertRegex(payload, r"^[1-9][0-9]*[!%+-]\n$")

    def test_freeze_unfreeze_track_and_audit(self) -> None:
        _root, _task_dir, audit, watcher, service = self._setup()
        procs = make_fake_procs()
        with mock.patch.object(core, "snapshot_processes", return_value=procs):
            with mock.patch.object(core, "get_windows_for_pid", side_effect=windows_for_pid):
                freeze_result = service.freeze(pid=9003)
                self.assertTrue(freeze_result["freeze"]["task"]["consumed"])
                status = service.status()
                tracked = status["tracked_targets"]
                self.assertEqual([item["pid"] for item in tracked], [9003])
                self.assertTrue(tracked[0]["alive"])
                unfreeze_result = service.unfreeze(pid=9003)
                self.assertTrue(unfreeze_result["unfreeze"]["task"]["consumed"])
                status2 = service.status()
                self.assertEqual(status2["tracked_targets"], [])
        self.assertEqual(watcher.payloads, ["9003!\n", "9003%\n"])
        self._assert_payloads_format_one(watcher.payloads)
        records = _read_audit(audit)
        freeze_records = [r for r in records if r["action"] == "freeze"]
        unfreeze_records = [r for r in records if r["action"] == "unfreeze"]
        self.assertEqual(len(freeze_records), 1)
        self.assertEqual(freeze_records[0]["result"], "success")
        self.assertEqual(freeze_records[0]["code"], "OK")
        self.assertEqual(freeze_records[0]["target_pid"], 9003)
        self.assertEqual(freeze_records[0]["target_name"], "Beta.exe")
        self.assertIn("time", freeze_records[0])
        self.assertEqual(unfreeze_records[0]["result"], "success")
        self.assertEqual(unfreeze_records[0]["target_pid"], 9003)

    def test_name_resolution_service_errors_and_audit(self) -> None:
        _root, _task_dir, audit, watcher, service = self._setup()
        procs = make_fake_procs()
        with mock.patch.object(core, "snapshot_processes", return_value=procs):
            self.assertTrue(service.freeze(name="beta.exe")["freeze"]["task"]["consumed"])
            self.assertTrue(service.unfreeze(name="Beta")["unfreeze"]["task"]["consumed"])
            with self.assertRaises(core.HfcError) as cm:
                service.freeze(name="Alpha")
            self.assertEqual(cm.exception.code, "AMBIGUOUS_PROCESS_NAME")
            self.assertEqual(sorted(c["pid"] for c in cm.exception.details["candidates"]), [9001, 9002])
            with self.assertRaises(core.HfcError) as cm2:
                service.freeze(name="Bet")
            self.assertEqual(cm2.exception.code, "PROCESS_NOT_FOUND")
            with self.assertRaises(core.HfcError) as cm3:
                service.freeze(name="svchost")
            self.assertEqual(cm3.exception.code, "PROTECTED_PROCESS")
            with self.assertRaises(core.HfcError) as cm4:
                service.freeze(pid=9004)
            self.assertEqual(cm4.exception.code, "PROTECTED_PROCESS")
            with self.assertRaises(core.HfcError) as cm5:
                service.freeze(pid=424242)
            self.assertEqual(cm5.exception.code, "PROCESS_NOT_FOUND")
            malicious_name = "9003!\nimport os; os.system('calc')"
            with self.assertRaises(core.HfcError) as cm6:
                service.freeze(name=malicious_name)
            self.assertEqual(cm6.exception.code, "PROCESS_NOT_FOUND")
        self.assertEqual(watcher.payloads, ["9003!\n", "9003%\n"])
        self._assert_payloads_format_one(watcher.payloads)
        records = _read_audit(audit)
        error_records = [r for r in records if r["result"] == "error"]
        codes = [r["code"] for r in error_records]
        self.assertIn("AMBIGUOUS_PROCESS_NAME", codes)
        self.assertIn("PROCESS_NOT_FOUND", codes)
        self.assertIn("PROTECTED_PROCESS", codes)
        ambiguous = next(r for r in error_records if r["code"] == "AMBIGUOUS_PROCESS_NAME")
        self.assertEqual(ambiguous["action"], "freeze")
        self.assertEqual(ambiguous["target_name"], "Alpha")
        malicious_record = next(r for r in error_records if r["target_name"] == malicious_name)
        self.assertEqual(malicious_record["result"], "error")

    def test_hide_show_window_and_no_window(self) -> None:
        _root, _task_dir, audit, watcher, service = self._setup()
        procs = make_fake_procs()
        with mock.patch.object(core, "snapshot_processes", return_value=procs):
            with mock.patch.object(core, "get_windows_for_pid", side_effect=windows_for_pid):
                hide_result = service.hide_window(pid=9003)
                self.assertTrue(hide_result["hide_window"]["applied"])
                self.assertEqual(hide_result["hide_window"]["windows_found"], 1)
                show_result = service.show_window(pid=9003)
                self.assertTrue(show_result["show_window"]["applied"])
                with self.assertRaises(core.HfcError) as cm:
                    service.hide_window(pid=9008)
                self.assertEqual(cm.exception.code, "NO_WINDOW")
                self.assertEqual(cm.exception.details["windows_found"], 0)
                with self.assertRaises(core.HfcError) as cm2:
                    service.show_window(name="worker")
                self.assertEqual(cm2.exception.code, "NO_WINDOW")
        self.assertEqual(watcher.payloads, ["9003-\n", "9003+\n"])
        self._assert_payloads_format_one(watcher.payloads)
        records = _read_audit(audit)
        self.assertTrue(any(r["action"] == "hide_window" and r["code"] == "NO_WINDOW" for r in records))
        self.assertTrue(any(r["action"] == "show_window" and r["code"] == "NO_WINDOW" for r in records))

    def test_combo_tools_reuse_underlying_actions(self) -> None:
        _root, _task_dir, audit, watcher, service = self._setup()
        procs = make_fake_procs()
        with mock.patch.object(core, "snapshot_processes", return_value=procs):
            with mock.patch.object(core, "get_windows_for_pid", side_effect=windows_for_pid):
                result = service.hide_all(pid=9003)
                self.assertTrue(result["frozen"])
                self.assertTrue(result["hidden"])
                self.assertEqual(watcher.payloads, ["9003-\n", "9003!\n"])
                status_after_hide_all = service.status()
                tracked = status_after_hide_all["tracked_targets"]
                self.assertEqual([item["pid"] for item in tracked], [9003])
                self.assertTrue(tracked[0]["hidden_by_mcp"])
                self.assertFalse(tracked[0]["window_visible"])
                self.assertTrue(tracked[0]["has_window"])
                self.assertTrue(tracked[0]["alive"])

                repeat = service.hide_all(pid=9003)
                self.assertTrue(repeat["idempotent_skip"])
                self.assertTrue(repeat["frozen"])
                self.assertTrue(repeat["hidden"])
                self.assertEqual(repeat["hide_window"]["code"], "ALREADY_FROZEN")
                self.assertTrue(repeat["freeze"]["skipped"])
                self.assertEqual(watcher.payloads, ["9003-\n", "9003!\n"])
                tracked_repeat = service.status()["tracked_targets"]
                self.assertTrue(tracked_repeat[0]["hidden_by_mcp"])
                self.assertFalse(tracked_repeat[0]["window_visible"])

                restore = service.restore_all(pid=9003)
                self.assertTrue(restore["restored"])
                self.assertTrue(restore["window_shown"])
                self.assertEqual(watcher.payloads, ["9003-\n", "9003!\n", "9003%\n", "9003+\n"])
                self.assertEqual(service.status()["tracked_targets"], [])

                windowless = service.hide_all(pid=9008)
                self.assertTrue(windowless["frozen"])
                self.assertFalse(windowless["hidden"])
                self.assertEqual(windowless["hide_window"]["code"], "NO_WINDOW")
                tracked_windowless = service.status()["tracked_targets"]
                self.assertEqual([item["pid"] for item in tracked_windowless], [9008])
                self.assertFalse(tracked_windowless[0]["hidden_by_mcp"])
                self.assertFalse(tracked_windowless[0]["window_visible"])
                restore_windowless = service.restore_all(pid=9008)
                self.assertTrue(restore_windowless["restored"])
                self.assertFalse(restore_windowless["window_shown"])
                self.assertEqual(restore_windowless["show_window"]["code"], "NO_WINDOW")
                self.assertEqual(service.status()["tracked_targets"], [])
        self.assertEqual(
            watcher.payloads,
            ["9003-\n", "9003!\n", "9003%\n", "9003+\n", "9008!\n", "9008%\n"],
        )
        self._assert_payloads_format_one(watcher.payloads)
        records = _read_audit(audit)
        combo_freeze = [r for r in records if r["action"] == "freeze" and r.get("via") == "snow_hide_all"]
        combo_hide = [r for r in records if r["action"] == "hide_window" and r.get("via") == "snow_hide_all"]
        self.assertTrue(combo_freeze)
        self.assertTrue(any(r["result"] == "success" for r in combo_hide))
        self.assertTrue(any(r["result"] == "skipped" and r["code"] == "NO_WINDOW" for r in combo_hide))
        self.assertTrue(any(r["action"] == "snow_hide_all" and r["code"] == "ALREADY_FROZEN" for r in records))

    def test_frozen_target_standalone_window_actions_rejected(self) -> None:
        _root, _task_dir, audit, watcher, service = self._setup()
        procs = make_fake_procs()
        with mock.patch.object(core, "snapshot_processes", return_value=procs):
            with mock.patch.object(core, "get_windows_for_pid", side_effect=windows_for_pid):
                service.freeze(pid=9003)
                self.assertEqual(watcher.payloads, ["9003!\n"])

                with self.assertRaises(core.HfcError) as hide_cm:
                    service.hide_window(pid=9003)
                self.assertEqual(hide_cm.exception.code, "TARGET_FROZEN_WINDOW_UNSAFE")
                self.assertEqual(hide_cm.exception.details["marker"], "-")
                self.assertEqual(watcher.payloads, ["9003!\n"])

                with self.assertRaises(core.HfcError) as show_cm:
                    service.show_window(name="Beta")
                self.assertEqual(show_cm.exception.code, "TARGET_FROZEN_WINDOW_UNSAFE")
                self.assertEqual(show_cm.exception.details["marker"], "+")
                self.assertEqual(watcher.payloads, ["9003!\n"])

                skipped = service.hide_all(pid=9003)
                self.assertTrue(skipped["idempotent_skip"])
                self.assertFalse(skipped["hidden"])
                self.assertEqual(skipped["hide_window"]["code"], "ALREADY_FROZEN")
                self.assertEqual(watcher.payloads, ["9003!\n"])

                restored = service.restore_all(pid=9003)
                self.assertTrue(restored["restored"])
                self.assertTrue(restored["window_shown"])
                self.assertEqual(watcher.payloads, ["9003!\n", "9003%\n", "9003+\n"])
                self.assertEqual(service.status()["tracked_targets"], [])

                allowed = service.hide_window(pid=9003)
                self.assertTrue(allowed["hide_window"]["applied"])
                self.assertEqual(watcher.payloads, ["9003!\n", "9003%\n", "9003+\n", "9003-\n"])
        records = _read_audit(audit)
        unsafe_records = [r for r in records if r["code"] == "TARGET_FROZEN_WINDOW_UNSAFE"]
        self.assertEqual({r["action"] for r in unsafe_records}, {"hide_window", "show_window"})
        self.assertTrue(any(r["action"] == "snow_hide_all" and r["result"] == "skipped" for r in records))

    def test_audit_failures_are_explicit_for_read_and_no_window_skip(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        task_dir = root / "hfc"
        task_dir.mkdir()
        audit_dir = root / "audit-dir"
        audit_dir.mkdir()
        service = core.FreezerService(task_dir=task_dir, audit_log=audit_dir, timeout_sec=1.0)
        procs = make_fake_procs()
        with mock.patch.object(core, "snapshot_processes", return_value=procs):
            with mock.patch.object(core, "get_windows_for_pid", side_effect=windows_for_pid):
                with self.assertRaises(core.HfcError) as list_cm:
                    service.list_processes(procs=procs)
                self.assertEqual(list_cm.exception.code, "AUDIT_LOG_FAILED")
                self.assertIn("operation_result", list_cm.exception.details)

                with self.assertRaises(core.HfcError) as status_cm:
                    service.status()
                self.assertEqual(status_cm.exception.code, "AUDIT_LOG_FAILED")
                self.assertIn("operation_result", status_cm.exception.details)

                with self.assertRaises(core.HfcError) as skip_cm:
                    service.hide_all(pid=9008)
                self.assertEqual(skip_cm.exception.code, "AUDIT_LOG_FAILED")
                self.assertEqual(skip_cm.exception.details["operation_result"]["code"], "NO_WINDOW")
                self.assertFalse((task_dir / "task").exists())

                with self.assertRaises(core.HfcError) as error_cm:
                    service.freeze(pid=9004)
                self.assertEqual(error_cm.exception.code, "AUDIT_LOG_FAILED")
                self.assertEqual(
                    error_cm.exception.details["original_error"]["code"], "PROTECTED_PROCESS"
                )

    def test_audit_log_conflicts_with_task_file(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        task_dir = root / "hfc"
        task_dir.mkdir()
        service = core.FreezerService(
            task_dir=task_dir,
            audit_log=task_dir / "." / "task",
            timeout_sec=1.0,
        )
        with mock.patch.object(core, "snapshot_processes", return_value=make_fake_procs()):
            with self.assertRaises(core.HfcError) as cm:
                service.status()
        self.assertEqual(cm.exception.code, "AUDIT_LOG_FAILED")
        self.assertEqual(cm.exception.details["reason"], "audit_log_conflicts_task_file")
        self.assertEqual(cm.exception.details["task_path"], str(task_dir / "task"))
        self.assertFalse((task_dir / "task").exists())

    def test_status_relative_and_short_task_dir_detects_watcher(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        hfc_dir = root / "hfc-long-directory-name-for-short-status"
        hfc_dir.mkdir()
        for filename in ("pythonw.exe", "python.exe", "SklearnHF.pyd"):
            (hfc_dir / filename).write_bytes(b"stub")
        exe = hfc_dir / "pythonw.exe"
        procs = [
            core.ProcessInfo(pid=9005, ppid=100, name="pythonw.exe", exe=str(exe))
            if p.pid == 9005
            else p
            for p in make_fake_procs()
        ]
        original_cwd = os.getcwd()
        os.chdir(root)
        try:
            with mock.patch.dict(os.environ, {"HFC_TASK_DIR": hfc_dir.name}, clear=False):
                service = core.FreezerService(audit_log=root / "audit-rel.log", timeout_sec=1.0)
                with mock.patch.object(core, "snapshot_processes", return_value=procs):
                    status = service.status()
                self.assertTrue(status["dir_exists"])
                self.assertTrue(status["writable"])
                self.assertTrue(status["hfcomponents_installed"])
                self.assertTrue(status["watcher_running"])
                self.assertEqual(status["watcher_pids"], [9005])
                self.assertTrue(status["ready_for_tasks"])

            short_dir = _get_short_path(hfc_dir)
            if short_dir and os.path.normcase(short_dir) != os.path.normcase(str(hfc_dir)):
                with mock.patch.dict(os.environ, {"HFC_TASK_DIR": short_dir}, clear=False):
                    service_short = core.FreezerService(
                        audit_log=root / "audit-short.log", timeout_sec=1.0
                    )
                    with mock.patch.object(core, "snapshot_processes", return_value=procs):
                        status_short = service_short.status()
                    self.assertTrue(status_short["watcher_running"])
                    self.assertEqual(status_short["watcher_pids"], [9005])
                    self.assertTrue(status_short["ready_for_tasks"])
        finally:
            os.chdir(original_cwd)

    def test_status_checks_channel_components_watcher_and_tracked(self) -> None:
        root, task_dir, audit, watcher, service = self._setup()
        for filename in ("pythonw.exe", "python.exe", "SklearnHF.pyd"):
            (task_dir / filename).write_bytes(b"stub")
        procs = make_fake_procs() + [
            core.ProcessInfo(
                pid=9010,
                ppid=1,
                name="雪藏Hsfreezer.exe",
                exe=r"C:\HsFreezer\雪藏Hsfreezer.exe",
            )
        ]
        with mock.patch.object(core, "snapshot_processes", return_value=procs):
            with mock.patch.object(core, "get_windows_for_pid", side_effect=windows_for_pid):
                service.freeze(pid=9003)
                status = service.status()
        self.assertTrue(status["dir_exists"])
        self.assertTrue(status["writable"])
        self.assertIsNone(status["write_error"])
        self.assertTrue(status["hfcomponents_installed"])
        self.assertEqual(
            status["components"],
            {"pythonw.exe": True, "python.exe": True, "SklearnHF.pyd": True},
        )
        self.assertTrue(status["watcher_running"])
        self.assertEqual(status["watcher_pids"], [9005])
        self.assertTrue(status["hsfreezer_installed"])
        self.assertTrue(status["ready_for_tasks"])
        self.assertEqual(status["backend"]["format_two_python_exec"], "disabled_by_design")
        self.assertEqual(status["audit_log"], str(audit))
        self.assertEqual([t["pid"] for t in status["tracked_targets"]], [9003])
        self.assertFalse(status["task_pending"])
        self.assertEqual([p.name for p in task_dir.iterdir() if p.name.startswith(".plus-write-probe")], [])

    def test_status_missing_dir(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="hfc-status-"))
        self.addCleanup(lambda: shutil.rmtree(root, ignore_errors=True))
        missing = root / "missing"
        service = core.FreezerService(task_dir=missing, audit_log=root / "audit.log", timeout_sec=1.0)
        procs = [p for p in make_fake_procs() if p.pid != 9005]
        with mock.patch.object(core, "snapshot_processes", return_value=procs):
            status = service.status()
        self.assertFalse(status["dir_exists"])
        self.assertFalse(status["writable"])
        self.assertIn("目录不存在", status["write_error"])
        self.assertFalse(status["hfcomponents_installed"])
        self.assertFalse(status["watcher_running"])
        self.assertFalse(status["ready_for_tasks"])

    def test_list_processes_filters_sorts_limits_and_audits(self) -> None:
        root, task_dir, audit, watcher, service = self._setup()
        procs = make_fake_procs()
        with mock.patch.object(core, "snapshot_processes", return_value=procs):
            result = service.list_processes(limit=50)
            names = [p["name"] for p in result["processes"]]
            self.assertNotIn("svchost.exe", names)
            self.assertNotIn("pythonw.exe", names)
            pids = [p["pid"] for p in result["processes"]]
            self.assertEqual(pids[:4], [9007, 9001, 9003, 9006])
            self.assertLess(pids.index(9002), pids.index(9009))
            self.assertLess(pids.index(9009), pids.index(9008))
            first = result["processes"][0]
            self.assertEqual(first["pid"], 9007)
            self.assertTrue(first["has_window"])
            self.assertTrue(first["window_visible"])
            self.assertEqual(first["window_title"], "Game Window")
            self.assertEqual(first["memory_mb"], 500.0)

            query_result = service.list_processes(query="alp")
            self.assertEqual([p["pid"] for p in query_result["processes"]], [9001, 9002])
            hidden = next(p for p in query_result["processes"] if p["pid"] == 9002)
            self.assertTrue(hidden["has_window"])
            self.assertFalse(hidden["window_visible"])

            py_result = service.list_processes(query="PYTHON")
            self.assertEqual([p["pid"] for p in py_result["processes"]], [9009])

            limited = service.list_processes(limit=2)
            self.assertEqual(len(limited["processes"]), 2)
            self.assertTrue(limited["truncated"])
            self.assertEqual(limited["returned"], 2)
            self.assertEqual(limited["matched"], 7)

            with self.assertRaises(core.HfcError) as cm:
                service.list_processes(limit=0)
            self.assertEqual(cm.exception.code, "INVALID_ARGUMENTS")
            with self.assertRaises(core.HfcError) as cm2:
                service.list_processes(limit=201)
            self.assertEqual(cm2.exception.code, "INVALID_ARGUMENTS")
            with self.assertRaises(core.HfcError) as cm3:
                service.list_processes(query=123)  # type: ignore[arg-type]
            self.assertEqual(cm3.exception.code, "INVALID_ARGUMENTS")
        records = _read_audit(audit)
        self.assertTrue(any(r["action"] == "list_processes" for r in records))
        self.assertEqual(watcher.payloads, [])


class WindowTests(unittest.TestCase):
    def test_helper_window_filter(self) -> None:
        self.assertTrue(core._is_ignored_helper_window("Default IME", "IME"))
        self.assertTrue(core._is_ignored_helper_window("MSCTFIME UI", "MSCTFIME UI"))
        self.assertTrue(core._is_ignored_helper_window("TtkMonitorWindow", "TtkMonitorClass"))
        self.assertFalse(core._is_ignored_helper_window("HsFreezer-plus canary test window", "TkTopLevel"))
        self.assertFalse(core._is_ignored_helper_window("Some App", "Chrome_WidgetWin_1"))

    def test_window_summary_hidden_real_window(self) -> None:
        has_window, visible, title = core._window_summary(
            [core.WindowInfo(hwnd=1, title="Hidden App Window", visible=False)]
        )
        self.assertTrue(has_window)
        self.assertFalse(visible)
        self.assertEqual(title, "Hidden App Window")
        self.assertEqual(core._window_summary([]), (False, False, None))


if __name__ == "__main__":
    unittest.main()
