from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from tests.support import ROOT, FakeWatcher

from mcp_server import hfsfreezer as core


class StdioProcessClient:
    def __init__(self, env: dict[str, str]):
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "mcp_server.server"],
            cwd=str(ROOT),
            env=env,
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

    def _read_stdout(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self._lines.put(line)

    def request(self, method: str, params=None, timeout: float = 20.0) -> dict:
        self._next_id += 1
        request_id = self._next_id
        message = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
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

    def notify(self, method: str, params=None) -> None:
        message = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        self.send(message)

    def send(self, message: dict) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(message, ensure_ascii=False) + "\n")
        self.proc.stdin.flush()

    def call_tool(self, name: str, arguments: dict) -> tuple[dict, bool]:
        response = self.request("tools/call", {"name": name, "arguments": arguments})
        self.assert_no_rpc_error(response)
        result = response["result"]
        payload = json.loads(result["content"][0]["text"])
        return payload, bool(result["isError"])

    @staticmethod
    def assert_no_rpc_error(response: dict) -> None:
        if "error" in response:
            raise AssertionError(f"JSON-RPC error: {response['error']}")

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


class StdioEndToEndTests(unittest.TestCase):
    def test_stdio_jsonrpc_roundtrip_with_simulated_task_channel(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        task_dir = root / "hfc"
        task_dir.mkdir()
        for filename in ("pythonw.exe", "python.exe", "SklearnHF.pyd"):
            (task_dir / filename).write_bytes(b"stub")
        audit_log = root / "audit.log"
        env = dict(os.environ)
        env["HFC_TASK_DIR"] = str(task_dir)
        env["HFC_AUDIT_LOG"] = str(audit_log)
        env["HFC_TASK_TIMEOUT_SEC"] = "3"
        env["PYTHONIOENCODING"] = "utf-8"

        watcher = FakeWatcher(task_dir).start()
        self.addCleanup(watcher.stop)

        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        target = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
        self.addCleanup(lambda: (target.poll() is None and target.terminate()) or target.wait(timeout=5))

        client = StdioProcessClient(env)
        self.addCleanup(client.close)

        init = client.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "stdio-e2e", "version": "1.0"},
            },
        )
        client.assert_no_rpc_error(init)
        self.assertEqual(init["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(init["result"]["serverInfo"]["name"], core.SERVER_NAME)

        client.notify("notifications/initialized")

        tools_response = client.request("tools/list", {})
        client.assert_no_rpc_error(tools_response)
        tool_names = [t["name"] for t in tools_response["result"]["tools"]]
        self.assertIn("snow_freeze", tool_names)
        self.assertIn("snow_unfreeze", tool_names)
        self.assertEqual(len(tool_names), 8)

        status_payload, status_is_error = client.call_tool("hfc_status", {})
        self.assertFalse(status_is_error)
        self.assertTrue(status_payload["ok"])
        self.assertTrue(status_payload["dir_exists"])
        self.assertTrue(status_payload["writable"])
        self.assertTrue(status_payload["hfcomponents_installed"])
        self.assertEqual(status_payload["backend"]["format_two_python_exec"], "disabled_by_design")

        list_payload, list_is_error = client.call_tool("list_processes", {"query": "python", "limit": 50})
        self.assertFalse(list_is_error)
        self.assertTrue(list_payload["ok"])
        pids = [p["pid"] for p in list_payload["processes"]]
        self.assertIn(target.pid, pids)
        target_view = next(p for p in list_payload["processes"] if p["pid"] == target.pid)
        self.assertFalse(target_view["has_window"])
        self.assertTrue(target_view["exe"])
        self.assertGreater(target_view["memory_mb"], 0)

        freeze_payload, freeze_is_error = client.call_tool("snow_freeze", {"pid": target.pid})
        self.assertFalse(freeze_is_error)
        self.assertTrue(freeze_payload["ok"])
        self.assertTrue(freeze_payload["freeze"]["task"]["consumed"])
        self.assertEqual(watcher.payloads, [f"{target.pid}!\n"])

        unfreeze_payload, unfreeze_is_error = client.call_tool("snow_unfreeze", {"pid": target.pid})
        self.assertFalse(unfreeze_is_error)
        self.assertTrue(unfreeze_payload["ok"])
        self.assertTrue(unfreeze_payload["unfreeze"]["task"]["consumed"])
        self.assertEqual(watcher.payloads, [f"{target.pid}!\n", f"{target.pid}%\n"])

        hide_payload, hide_is_error = client.call_tool("snow_hide_window", {"pid": target.pid})
        self.assertTrue(hide_is_error)
        self.assertFalse(hide_payload["ok"])
        self.assertEqual(hide_payload["error"]["code"], "NO_WINDOW")
        self.assertEqual(len(watcher.payloads), 2)

        status_payload2, status_is_error2 = client.call_tool("hfc_status", {})
        self.assertFalse(status_is_error2)
        self.assertEqual(status_payload2["tracked_targets"], [])
        self.assertFalse(status_payload2["task_pending"])

        for payload in watcher.payloads:
            self.assertRegex(payload, r"^[1-9][0-9]*[!%+-]\n$")

        returncode, stderr = client.close()
        self.assertEqual(returncode, 0)
        self.assertEqual(stderr.strip(), "")
        self.assertTrue(audit_log.exists())
        records = [json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines()]
        actions = [r["action"] for r in records]
        self.assertIn("freeze", actions)
        self.assertIn("unfreeze", actions)
        self.assertIn("hide_window", actions)
        self.assertTrue(all("time" in r and "result" in r for r in records))

        if target.poll() is None:
            target.terminate()
            target.wait(timeout=5)
        self.assertIsNotNone(target.poll())


if __name__ == "__main__":
    unittest.main()
