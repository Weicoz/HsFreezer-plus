from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.support import ROOT, FakeWatcher, make_fake_procs, windows_for_pid

from mcp_server import hfsfreezer as core


def _read_audit(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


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
            "SecurityHealthService.exe",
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
                original_replace = os.replace
                replace_calls: list[tuple[Path, Path]] = []

                def spy_replace(src, dst):
                    replace_calls.append((Path(src), Path(dst)))
                    return original_replace(src, dst)

                with mock.patch.object(core.os, "replace", side_effect=spy_replace):
                    result = core.submit_task(task_dir, 4321, "!")
                self.assertTrue(result["consumed"])
                self.assertEqual(watcher.payloads, ["4321!\n"])
                self.assertEqual(len(replace_calls), 1)
                self.assertEqual(replace_calls[0][0].parent, task_dir)
                self.assertTrue(replace_calls[0][0].name.startswith(".plus-task-"))
                self.assertEqual(replace_calls[0][1], task_dir / "task")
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

            with mock.patch.object(core.os, "replace", side_effect=PermissionError("replace denied")):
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
                restore = service.restore_all(pid=9003)
                self.assertTrue(restore["restored"])
                self.assertTrue(restore["window_shown"])
                self.assertEqual(watcher.payloads, ["9003-\n", "9003!\n", "9003%\n", "9003+\n"])

                windowless = service.hide_all(pid=9008)
                self.assertTrue(windowless["frozen"])
                self.assertFalse(windowless["hidden"])
                self.assertEqual(windowless["hide_window"]["code"], "NO_WINDOW")
                restore_windowless = service.restore_all(pid=9008)
                self.assertTrue(restore_windowless["restored"])
                self.assertFalse(restore_windowless["window_shown"])
                self.assertEqual(restore_windowless["show_window"]["code"], "NO_WINDOW")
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


if __name__ == "__main__":
    unittest.main()
