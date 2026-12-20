from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.support import FakeWatcher, make_fake_procs, windows_for_pid

from mcp_server import cli
from mcp_server import hfsfreezer as core


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.task_dir = self.root / "hfc"
        self.task_dir.mkdir()
        for filename in ("pythonw.exe", "python.exe", "SklearnHF.pyd"):
            (self.task_dir / filename).write_bytes(b"stub")
        self.audit = self.root / "audit.log"
        self.procs = make_fake_procs()

    def _env(self, **extra: str):
        values = {
            "HFC_TASK_DIR": str(self.task_dir),
            "HFC_AUDIT_LOG": str(self.audit),
            "HFC_TASK_TIMEOUT_SEC": "2",
        }
        values.update(extra)
        return mock.patch.dict(os.environ, values, clear=False)

    def _run_cli(
        self,
        argv: list[str],
        *,
        procs: list[core.ProcessInfo] | None = None,
        windows: bool = True,
    ) -> tuple[int, str, str]:
        procs = self.procs if procs is None else procs
        stdout = io.StringIO()
        stderr = io.StringIO()
        with self._env():
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(core, "snapshot_processes", return_value=procs))
                if windows:
                    stack.enter_context(
                        mock.patch.object(core, "get_windows_for_pid", side_effect=windows_for_pid)
                    )
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    code = cli.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def _audit_records(self) -> list[dict]:
        if not self.audit.exists():
            return []
        return [json.loads(line) for line in self.audit.read_text(encoding="utf-8").splitlines() if line.strip()]

    def test_exit_code_map(self) -> None:
        self.assertEqual(cli.exit_code_for_error("PROTECTED_PROCESS"), 4)
        self.assertEqual(cli.exit_code_for_error("AMBIGUOUS_PROCESS_NAME"), 3)
        self.assertEqual(cli.exit_code_for_error("PROCESS_NOT_FOUND"), 3)
        self.assertEqual(cli.exit_code_for_error("NO_WINDOW"), 3)
        self.assertEqual(cli.exit_code_for_error("TARGET_FROZEN_WINDOW_UNSAFE"), 3)
        self.assertEqual(cli.exit_code_for_error("TASK_NOT_CONSUMED"), 5)
        self.assertEqual(cli.exit_code_for_error("TASK_WRITE_DENIED"), 5)
        self.assertEqual(cli.exit_code_for_error("AUDIT_LOG_FAILED"), 6)
        self.assertEqual(cli.exit_code_for_error("INVALID_ARGUMENTS"), 2)
        self.assertEqual(cli.exit_code_for_error("SOMETHING_UNKNOWN"), 1)
        self.assertEqual(
            len(
                {
                    cli.EXIT_INTERNAL,
                    cli.EXIT_USAGE,
                    cli.EXIT_TARGET,
                    cli.EXIT_PROTECTED,
                    cli.EXIT_CHANNEL,
                    cli.EXIT_AUDIT,
                }
            ),
            6,
        )

    def test_json_status_both_flag_positions(self) -> None:
        for argv in (["--json", "status"], ["status", "--json"], ["status", "-j"]):
            with self.subTest(argv=argv):
                code, out, err = self._run_cli(argv)
                self.assertEqual(code, cli.EXIT_OK)
                self.assertEqual(err, "")
                payload = json.loads(out)
                self.assertTrue(payload["ok"])
                self.assertTrue(payload["dir_exists"])
                self.assertTrue(payload["writable"])
                self.assertTrue(payload["hfcomponents_installed"])
                self.assertTrue(payload["watcher_running"])
                self.assertTrue(payload["ready_for_tasks"])
                self.assertEqual(payload["backend"]["format_two_python_exec"], "disabled_by_design")
                self.assertEqual(payload["audit_log"], str(self.audit))

    def test_json_list_query_and_limit(self) -> None:
        code, out, err = self._run_cli(["list", "--query", "alp", "--limit", "1", "--json"])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["matched"], 2)
        self.assertEqual(payload["returned"], 1)
        self.assertTrue(payload["truncated"])
        self.assertEqual([p["pid"] for p in payload["processes"]], [9001])

        code2, out2, _ = self._run_cli(["list", "--query", "PYTHON", "--json"])
        self.assertEqual(code2, cli.EXIT_OK)
        self.assertEqual([p["pid"] for p in json.loads(out2)["processes"]], [9009])

        bad_limit = self._run_cli(["list", "--limit", "0", "--json"])
        self.assertEqual(bad_limit[0], cli.EXIT_USAGE)
        self.assertEqual(json.loads(bad_limit[1])["error"]["code"], "INVALID_ARGUMENTS")
        bad_type = self._run_cli(["list", "--limit", "abc", "--json"])
        self.assertEqual(bad_type[0], cli.EXIT_USAGE)
        self.assertEqual(json.loads(bad_type[1])["error"]["code"], "INVALID_ARGUMENTS")

    def test_json_freeze_unfreeze_by_pid_and_unique_name(self) -> None:
        watcher = FakeWatcher(self.task_dir).start()
        self.addCleanup(watcher.stop)

        code, out, err = self._run_cli(["--json", "freeze", "9003"])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["freeze"]["task"]["consumed"])
        self.assertEqual(payload["freeze"]["marker"], "!")
        self.assertEqual(watcher.payloads, ["9003!\n"])

        code2, out2, _ = self._run_cli(["unfreeze", "Beta", "--json"])
        self.assertEqual(code2, cli.EXIT_OK)
        payload2 = json.loads(out2)
        self.assertEqual(payload2["target"]["pid"], 9003)
        self.assertTrue(payload2["unfreeze"]["task"]["consumed"])
        self.assertEqual(watcher.payloads, ["9003!\n", "9003%\n"])

        code3, out3, _ = self._run_cli(["unfreeze", "9003.exe", "--json"])
        # 纯数字才会按 PID；9003.exe 是进程名，假进程表没有该名称
        self.assertEqual(code3, cli.EXIT_TARGET)
        self.assertEqual(json.loads(out3)["error"]["code"], "PROCESS_NOT_FOUND")

        records = self._audit_records()
        self.assertTrue(any(r["action"] == "freeze" and r["target_pid"] == 9003 for r in records))
        self.assertTrue(any(r["action"] == "unfreeze" and r["target_pid"] == 9003 for r in records))

    def test_ambiguity_and_protection_rejections(self) -> None:
        watcher = FakeWatcher(self.task_dir).start()
        self.addCleanup(watcher.stop)

        code, out, err = self._run_cli(["--json", "freeze", "Alpha"])
        self.assertEqual(code, cli.EXIT_TARGET)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], "AMBIGUOUS_PROCESS_NAME")
        self.assertEqual(sorted(c["pid"] for c in payload["error"]["details"]["candidates"]), [9001, 9002])

        code_h, out_h, err_h = self._run_cli(["freeze", "Alpha"])
        self.assertEqual(code_h, cli.EXIT_TARGET)
        self.assertEqual(out_h, "")
        self.assertIn("AMBIGUOUS_PROCESS_NAME", err_h)
        self.assertIn("9001", err_h)

        for argv, expected in [
            (["--json", "freeze", "9004"], "PROTECTED_PROCESS"),
            (["--json", "freeze", "svchost"], "PROTECTED_PROCESS"),
            (["--json", "freeze", "4"], "PROTECTED_PROCESS"),
            (["--json", "freeze", "NoSuch"], "PROCESS_NOT_FOUND"),
        ]:
            with self.subTest(argv=argv):
                c, o, _ = self._run_cli(argv)
                p = json.loads(o)
                self.assertFalse(p["ok"])
                self.assertEqual(p["error"]["code"], expected)
                self.assertEqual(c, cli.EXIT_PROTECTED if expected == "PROTECTED_PROCESS" else cli.EXIT_TARGET)
        self.assertEqual(watcher.payloads, [])

    def test_window_commands_and_no_window(self) -> None:
        watcher = FakeWatcher(self.task_dir).start()
        self.addCleanup(watcher.stop)

        code, out, _ = self._run_cli(["--json", "hide-window", "9003"])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertTrue(json.loads(out)["hide_window"]["applied"])
        code2, out2, _ = self._run_cli(["--json", "show-window", "Beta"])
        self.assertEqual(code2, cli.EXIT_OK)
        self.assertTrue(json.loads(out2)["show_window"]["applied"])
        self.assertEqual(watcher.payloads, ["9003-\n", "9003+\n"])

        for command in ("hide-window", "show-window"):
            with self.subTest(command=command):
                c, o, _ = self._run_cli(["--json", command, "9008"])
                self.assertEqual(c, cli.EXIT_TARGET)
                self.assertEqual(json.loads(o)["error"]["code"], "NO_WINDOW")
        self.assertEqual(watcher.payloads, ["9003-\n", "9003+\n"])

    def test_combo_commands(self) -> None:
        watcher = FakeWatcher(self.task_dir).start()
        self.addCleanup(watcher.stop)

        code, out, _ = self._run_cli(["--json", "hide-all", "9003"])
        self.assertEqual(code, cli.EXIT_OK)
        payload = json.loads(out)
        self.assertTrue(payload["frozen"])
        self.assertTrue(payload["hidden"])
        code2, out2, _ = self._run_cli(["--json", "restore-all", "9003"])
        self.assertEqual(code2, cli.EXIT_OK)
        payload2 = json.loads(out2)
        self.assertTrue(payload2["restored"])
        self.assertTrue(payload2["window_shown"])
        self.assertEqual(watcher.payloads, ["9003-\n", "9003!\n", "9003%\n", "9003+\n"])

        code3, out3, _ = self._run_cli(["--json", "hide-all", "9008"])
        self.assertEqual(code3, cli.EXIT_OK)
        payload3 = json.loads(out3)
        self.assertTrue(payload3["frozen"])
        self.assertFalse(payload3["hidden"])
        self.assertEqual(payload3["hide_window"]["code"], "NO_WINDOW")
        self.assertEqual(watcher.payloads[-1], "9008!\n")

    def test_human_output(self) -> None:
        watcher = FakeWatcher(self.task_dir).start()
        self.addCleanup(watcher.stop)

        code, out, err = self._run_cli(["status"])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertEqual(err, "")
        self.assertIn("ready_for_tasks: true", out)
        self.assertIn("仅格式一", out)

        code2, out2, _ = self._run_cli(["list", "--query", "Beta"])
        self.assertEqual(code2, cli.EXIT_OK)
        self.assertIn("Beta.exe", out2)
        self.assertIn("matched=1", out2)

        code3, out3, _ = self._run_cli(["freeze", "9003"])
        self.assertEqual(code3, cli.EXIT_OK)
        self.assertIn("[OK] freeze PID 9003 (Beta.exe)", out3)
        self.assertIn("consumed=", out3)

        code4, out4, _ = self._run_cli(["hide-all", "9003"])
        self.assertEqual(code4, cli.EXIT_OK)
        self.assertIn("[OK] hide-all", out4)
        self.assertIn("hidden=true", out4)

    def test_usage_errors_and_help(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            c = cli.main([])
        self.assertEqual(c, cli.EXIT_USAGE)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("INVALID_ARGUMENTS", stderr.getvalue())

        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            c2 = cli.main(["--json"])
        self.assertEqual(c2, cli.EXIT_USAGE)
        self.assertEqual(json.loads(stdout.getvalue())["error"]["code"], "INVALID_ARGUMENTS")
        self.assertEqual(stderr.getvalue(), "")

        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            c3 = cli.main(["freeze", "--json"])
        self.assertEqual(c3, cli.EXIT_USAGE)
        self.assertEqual(json.loads(stdout.getvalue())["error"]["code"], "INVALID_ARGUMENTS")

        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            c4 = cli.main(["--help"])
        self.assertEqual(c4, cli.EXIT_OK)
        self.assertIn("usage:", stdout.getvalue().lower())
        self.assertIn("先隐藏窗口再冻结", stdout.getvalue())

    def test_non_ascii_digits_are_invalid_arguments(self) -> None:
        for bad_target in ("²", "１２３", "١٢٣", "Ⅳ"):
            with self.subTest(target=bad_target):
                with self.assertRaises(core.HfcError) as cm:
                    cli._parse_target(bad_target)
                self.assertEqual(cm.exception.code, "INVALID_ARGUMENTS")
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main(["--json", "freeze", "²"])
        self.assertEqual(code, cli.EXIT_USAGE)
        self.assertEqual(json.loads(stdout.getvalue())["error"]["code"], "INVALID_ARGUMENTS")
        self.assertEqual(stderr.getvalue(), "")

    def test_channel_errors_and_timeout_exit_code(self) -> None:
        missing_dir = self.root / "missing"
        with self._env(HFC_TASK_DIR=str(missing_dir)):
            with mock.patch.object(core, "snapshot_processes", return_value=self.procs):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    code = cli.main(["--json", "freeze", "9003"])
        self.assertEqual(code, cli.EXIT_CHANNEL)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["error"]["code"], "TASK_DIR_NOT_FOUND")

        # 无常驻 watcher，且超时很短：应返回 TASK_NOT_CONSUMED 并撤回 task
        quiet_dir = self.root / "quiet-hfc"
        quiet_dir.mkdir()
        with self._env(HFC_TASK_DIR=str(quiet_dir), HFC_TASK_TIMEOUT_SEC="0.15"):
            with mock.patch.object(core, "snapshot_processes", return_value=self.procs):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    code2 = cli.main(["--json", "freeze", "9003"])
        self.assertEqual(code2, cli.EXIT_CHANNEL)
        payload2 = json.loads(stdout.getvalue())
        self.assertEqual(payload2["error"]["code"], "TASK_NOT_CONSUMED")
        self.assertTrue(payload2["error"]["details"]["withdrawn"])
        self.assertFalse((quiet_dir / "task").exists())

    def test_missing_dir_status_is_success_and_audit_failure_exit_code(self) -> None:
        missing_dir = self.root / "missing"
        with self._env(HFC_TASK_DIR=str(missing_dir)):
            with mock.patch.object(core, "snapshot_processes", return_value=self.procs):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    code = cli.main(["--json", "status"])
        self.assertEqual(code, cli.EXIT_OK)
        payload = json.loads(stdout.getvalue())
        self.assertFalse(payload["dir_exists"])
        self.assertFalse(payload["writable"])
        self.assertFalse(payload["ready_for_tasks"])

        with self._env(HFC_AUDIT_LOG=str(self.root)):
            stdout = io.StringIO()
            stderr = io.StringIO()
            with mock.patch.object(core, "snapshot_processes", return_value=self.procs):
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    code2 = cli.main(["--json", "status"])
        self.assertEqual(code2, cli.EXIT_AUDIT)
        self.assertEqual(json.loads(stdout.getvalue())["error"]["code"], "AUDIT_LOG_FAILED")

    def test_list_audit_failure_and_audit_task_conflict_exit_code(self) -> None:
        with self._env(HFC_AUDIT_LOG=str(self.root)):
            stdout = io.StringIO()
            stderr = io.StringIO()
            with mock.patch.object(core, "snapshot_processes", return_value=self.procs):
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    code = cli.main(["--json", "list"])
        self.assertEqual(code, cli.EXIT_AUDIT)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["error"]["code"], "AUDIT_LOG_FAILED")
        self.assertIn("operation_result", payload["error"]["details"])

        with self._env(HFC_AUDIT_LOG=str(self.root)):
            stdout = io.StringIO()
            stderr = io.StringIO()
            with mock.patch.object(core, "snapshot_processes", return_value=self.procs):
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    human_code = cli.main(["list"])
        self.assertEqual(human_code, cli.EXIT_AUDIT)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("AUDIT_LOG_FAILED", stderr.getvalue())

        conflict_audit = self.task_dir / "task"
        with self._env(HFC_AUDIT_LOG=str(conflict_audit)):
            stdout = io.StringIO()
            stderr = io.StringIO()
            with mock.patch.object(core, "snapshot_processes", return_value=self.procs):
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    conflict_code = cli.main(["--json", "status"])
        self.assertEqual(conflict_code, cli.EXIT_AUDIT)
        conflict_payload = json.loads(stdout.getvalue())
        self.assertEqual(conflict_payload["error"]["code"], "AUDIT_LOG_FAILED")
        self.assertEqual(conflict_payload["error"]["details"]["reason"], "audit_log_conflicts_task_file")
        self.assertFalse(conflict_audit.exists())

    def test_unexpected_internal_error_exit_code(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.object(cli, "_run", side_effect=RuntimeError("boom")):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = cli.main(["--json", "status"])
        self.assertEqual(code, cli.EXIT_INTERNAL)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["error"]["code"], "INTERNAL_ERROR")
        self.assertIn("RuntimeError", payload["error"]["message"])


if __name__ == "__main__":
    unittest.main()
