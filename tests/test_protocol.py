from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.support import make_fake_procs

from mcp_server import hfsfreezer as core
from mcp_server import server as mcp_server


def _request(server: mcp_server.McpStdioServer, method: str, params=None, request_id=1):
    message = {"jsonrpc": "2.0", "id": request_id, "method": method}
    if params is not None:
        message["params"] = params
    return server.process_line(json.dumps(message, ensure_ascii=False))


class ProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.task_dir = self.root / "hfc"
        self.task_dir.mkdir()
        for filename in ("pythonw.exe", "python.exe", "SklearnHF.pyd"):
            (self.task_dir / filename).write_bytes(b"stub")
        self.audit = self.root / "audit.log"
        self.service = core.FreezerService(task_dir=self.task_dir, audit_log=self.audit, timeout_sec=2.0)
        self.server = mcp_server.McpStdioServer(service=self.service, stderr=io.StringIO())

    def test_initialize_protocol_version_negotiation(self) -> None:
        for version in mcp_server.SUPPORTED_PROTOCOL_VERSIONS:
            response = _request(
                self.server,
                "initialize",
                {"protocolVersion": version, "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
            )
            self.assertEqual(response["jsonrpc"], "2.0")
            result = response["result"]
            self.assertEqual(result["protocolVersion"], version)
            self.assertEqual(result["serverInfo"]["name"], core.SERVER_NAME)
            self.assertEqual(result["serverInfo"]["version"], core.SERVER_VERSION)
            self.assertIn("tools", result["capabilities"])
            self.assertIn("instructions", result)
            self.assertIn("snow_hide_window", result["instructions"])
            self.assertIn("TARGET_FROZEN_WINDOW_UNSAFE", result["instructions"])

        fallback = _request(
            self.server,
            "initialize",
            {"protocolVersion": "1999-01-01", "capabilities": {}, "clientInfo": {}},
        )
        self.assertEqual(fallback["result"]["protocolVersion"], mcp_server.LATEST_PROTOCOL_VERSION)

        missing = _request(self.server, "initialize", {})
        self.assertEqual(missing["result"]["protocolVersion"], mcp_server.LATEST_PROTOCOL_VERSION)

        bad = _request(self.server, "initialize", {"protocolVersion": 123})
        self.assertEqual(bad["error"]["code"], mcp_server.INVALID_PARAMS)
        self.assertNotIn("result", bad)

    def test_initialized_notification_has_no_response(self) -> None:
        server = mcp_server.McpStdioServer(service=self.service, stderr=io.StringIO())
        self.assertIsNone(
            server.process_line(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        )
        self.assertTrue(server.initialized)
        self.assertIsNone(
            server.process_line(json.dumps({"jsonrpc": "2.0", "method": "notifications/unknown"}))
        )

    def test_tools_list_schema_completeness(self) -> None:
        response = _request(self.server, "tools/list", {}, request_id=2)
        tools = response["result"]["tools"]
        names = [t["name"] for t in tools]
        self.assertEqual(
            names,
            [
                "hfc_status",
                "list_processes",
                "snow_freeze",
                "snow_unfreeze",
                "snow_hide_window",
                "snow_show_window",
                "snow_hide_all",
                "snow_restore_all",
            ],
        )
        for tool in tools:
            self.assertTrue(tool["description"])
            schema = tool["inputSchema"]
            self.assertEqual(schema["type"], "object")
            self.assertFalse(schema["additionalProperties"])
            json.dumps(schema, ensure_ascii=False)
            if tool["name"].startswith("snow_"):
                self.assertEqual(len(schema["oneOf"]), 2)
                self.assertIn("pid", schema["properties"])
                self.assertIn("name", schema["properties"])
        list_schema = next(t for t in tools if t["name"] == "list_processes")["inputSchema"]
        self.assertEqual(list_schema["properties"]["limit"]["maximum"], 200)
        self.assertEqual(list_schema["properties"]["limit"]["default"], 50)
        descriptions = {t["name"]: t["description"] for t in tools}
        self.assertIn("不提交 task", descriptions["hfc_status"])
        self.assertIn("审计", descriptions["hfc_status"])
        self.assertIn("TARGET_FROZEN_WINDOW_UNSAFE", descriptions["snow_hide_window"])
        self.assertIn("TARGET_FROZEN_WINDOW_UNSAFE", descriptions["snow_show_window"])
        self.assertIn("idempotent_skip", descriptions["snow_hide_all"])
        self.assertIn("MSCTFIME UI", descriptions["list_processes"])

    def test_tools_call_hfc_status_and_list_processes(self) -> None:
        procs = make_fake_procs()
        with mock.patch.object(core, "snapshot_processes", return_value=procs):
            status_response = _request(
                self.server,
                "tools/call",
                {"name": "hfc_status", "arguments": {}},
                request_id=3,
            )
            self.assertFalse(status_response["result"]["isError"])
            status_payload = json.loads(status_response["result"]["content"][0]["text"])
            self.assertTrue(status_payload["ok"])
            self.assertTrue(status_payload["dir_exists"])
            self.assertTrue(status_payload["writable"])
            self.assertTrue(status_payload["hfcomponents_installed"])
            self.assertTrue(status_payload["watcher_running"])
            self.assertEqual(status_payload["backend"]["format_two_python_exec"], "disabled_by_design")
            self.assertEqual(status_payload["tracked_targets"], [])

            list_response = _request(
                self.server,
                "tools/call",
                {"name": "list_processes", "arguments": {"query": "alp", "limit": 5}},
                request_id=4,
            )
            self.assertFalse(list_response["result"]["isError"])
            list_payload = json.loads(list_response["result"]["content"][0]["text"])
            self.assertTrue(list_payload["ok"])
            self.assertEqual([p["pid"] for p in list_payload["processes"]], [9001, 9002])
            self.assertEqual(list_payload["matched"], 2)
            for process in list_payload["processes"]:
                self.assertIn("has_window", process)
                self.assertIn("window_visible", process)
                self.assertIn("memory_mb", process)
        self.assertTrue(self.audit.exists())
        records = [json.loads(line) for line in self.audit.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(any(r["action"] == "hfc_status" for r in records))
        self.assertTrue(any(r["action"] == "list_processes" for r in records))

    def test_domain_errors_are_tool_is_error(self) -> None:
        protected = _request(
            self.server,
            "tools/call",
            {"name": "snow_freeze", "arguments": {"pid": 4}},
            request_id=5,
        )
        self.assertNotIn("error", protected)
        self.assertTrue(protected["result"]["isError"])
        payload = json.loads(protected["result"]["content"][0]["text"])
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], "PROTECTED_PROCESS")

        procs = make_fake_procs()
        with mock.patch.object(core, "snapshot_processes", return_value=procs):
            ambiguous = _request(
                self.server,
                "tools/call",
                {"name": "snow_freeze", "arguments": {"name": "Alpha"}},
                request_id=6,
            )
            self.assertTrue(ambiguous["result"]["isError"])
            ambiguous_payload = json.loads(ambiguous["result"]["content"][0]["text"])
            self.assertEqual(ambiguous_payload["error"]["code"], "AMBIGUOUS_PROCESS_NAME")
            self.assertEqual(
                sorted(c["pid"] for c in ambiguous_payload["error"]["details"]["candidates"]),
                [9001, 9002],
            )

            not_found = _request(
                self.server,
                "tools/call",
                {"name": "snow_freeze", "arguments": {"pid": 424242}},
                request_id=7,
            )
            self.assertTrue(not_found["result"]["isError"])
            not_found_payload = json.loads(not_found["result"]["content"][0]["text"])
            self.assertEqual(not_found_payload["error"]["code"], "PROCESS_NOT_FOUND")

            no_window = _request(
                self.server,
                "tools/call",
                {"name": "snow_hide_window", "arguments": {"pid": 9008}},
                request_id=8,
            )
            self.assertTrue(no_window["result"]["isError"])
            no_window_payload = json.loads(no_window["result"]["content"][0]["text"])
            self.assertEqual(no_window_payload["error"]["code"], "NO_WINDOW")

    def test_protocol_errors_and_invalid_params(self) -> None:
        malformed = self.server.process_line("{not json")
        self.assertEqual(malformed["error"]["code"], mcp_server.PARSE_ERROR)
        self.assertIsNone(malformed["id"])

        not_object = self.server.process_line("[]")
        self.assertEqual(not_object["error"]["code"], mcp_server.INVALID_REQUEST)

        bad_version = self.server.process_line(json.dumps({"jsonrpc": "1.0", "id": 9, "method": "ping"}))
        self.assertEqual(bad_version["error"]["code"], mcp_server.INVALID_REQUEST)
        self.assertEqual(bad_version["id"], 9)

        missing_method = self.server.process_line(json.dumps({"jsonrpc": "2.0", "id": 10}))
        self.assertEqual(missing_method["error"]["code"], mcp_server.INVALID_REQUEST)

        unknown_method = _request(self.server, "no/such/method", {}, request_id=11)
        self.assertEqual(unknown_method["error"]["code"], mcp_server.METHOD_NOT_FOUND)
        self.assertEqual(unknown_method["id"], 11)

        ping = _request(self.server, "ping", {}, request_id=12)
        self.assertEqual(ping["result"], {})

        cases = [
            ("tools/call", {"name": "no_such_tool", "arguments": {}}),
            ("tools/call", {"name": "snow_freeze", "arguments": {}}),
            ("tools/call", {"name": "snow_freeze", "arguments": {"pid": 1, "name": "a"}}),
            ("tools/call", {"name": "snow_freeze", "arguments": {"pid": "1"}}),
            ("tools/call", {"name": "snow_freeze", "arguments": {"pid": 0}}),
            ("tools/call", {"name": "snow_freeze", "arguments": {"name": "   "}}),
            ("tools/call", {"name": "snow_freeze", "arguments": {"pid": 123, "extra": 1}}),
            ("tools/call", {"name": "list_processes", "arguments": {"limit": 0}}),
            ("tools/call", {"name": "list_processes", "arguments": {"limit": 201}}),
            ("tools/call", {"name": "list_processes", "arguments": {"limit": True}}),
            ("tools/call", {"name": "list_processes", "arguments": {"query": 123}}),
            ("tools/call", {"name": "hfc_status", "arguments": {"extra": 1}}),
            ("tools/call", {"name": "hfc_status", "arguments": []}),
            ("tools/call", {"name": 123, "arguments": {}}),
            ("tools/call", {"name": "hfc_status", "arguments": {}}, "not-object"),
        ]
        for index, case in enumerate(cases, start=100):
            method, params = case[0], case[1]
            if len(case) == 3:
                raw = {"jsonrpc": "2.0", "id": index, "method": method, "params": case[2]}
                response = self.server.process_line(json.dumps(raw))
            elif len(case) == 2 and method == "tools/call" and len(params) == 0:
                raw = {"jsonrpc": "2.0", "id": index, "method": method, "params": params}
                response = self.server.process_line(json.dumps(raw))
            else:
                response = _request(self.server, method, params, request_id=index)
            with self.subTest(case=case):
                self.assertIn("error", response)
                self.assertEqual(response["error"]["code"], mcp_server.INVALID_PARAMS)

    def test_non_object_params_is_invalid_params(self) -> None:
        raw = {"jsonrpc": "2.0", "id": 20, "method": "tools/list", "params": [1, 2]}
        response = self.server.process_line(json.dumps(raw))
        self.assertEqual(response["error"]["code"], mcp_server.INVALID_PARAMS)

    def test_invalid_ids_return_invalid_request(self) -> None:
        for bad_id in (True, False, {"a": 1}, [1, 2]):
            with self.subTest(bad_id=bad_id):
                raw = {"jsonrpc": "2.0", "id": bad_id, "method": "ping"}
                response = self.server.process_line(json.dumps(raw))
                self.assertEqual(response["error"]["code"], mcp_server.INVALID_REQUEST)
                self.assertIsNone(response["id"])
                self.assertNotIn("result", response)
        null_id = self.server.process_line(json.dumps({"jsonrpc": "2.0", "id": None, "method": "ping"}))
        self.assertEqual(null_id["result"], {})
        self.assertIsNone(null_id["id"])

    def test_unexpected_exception_returns_structured_tool_error(self) -> None:
        stderr = io.StringIO()
        server = mcp_server.McpStdioServer(service=self.service, stderr=stderr)
        with mock.patch.object(self.service, "status", side_effect=RuntimeError("boom")):
            response = _request(server, "tools/call", {"name": "hfc_status", "arguments": {}}, request_id=30)
        self.assertTrue(response["result"]["isError"])
        payload = json.loads(response["result"]["content"][0]["text"])
        self.assertEqual(payload["error"]["code"], "INTERNAL_ERROR")
        self.assertIn("RuntimeError", payload["error"]["message"])
        self.assertIn("RuntimeError", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
