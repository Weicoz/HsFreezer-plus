#!/usr/bin/env python3
"""HsFreezer-plus MCP server（stdio JSON-RPC 2.0，零第三方依赖）。

启动：
    python -m mcp_server.server
    python mcp_server/server.py
"""

from __future__ import annotations

import argparse
import json
import sys
import traceback
from pathlib import Path
from typing import Any, Callable, Optional

try:
    from . import hfsfreezer as core
except ImportError:  # 直接执行 mcp_server/server.py
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from mcp_server import hfsfreezer as core

SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
LATEST_PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[0]

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

INSTRUCTIONS = (
    "本服务通过 HFComponents 的 task 文件通道（仅格式一 '<PID><标记>'）控制进程冻结/解冻与窗口隐藏/显示。"
    "标记：! 冻结、% 解冻、- 隐藏窗口、+ 显示窗口。"
    "系统关键进程、雪藏自身程序、HFComponents/雪藏目录下的进程，以及本 MCP 服务自身和父进程链会被拒绝。"
    "重要：上游对已冻结进程的窗口调用 ShowWindow 会阻塞 task 轮询，因此不要对已冻结进程直接调用 "
    "snow_hide_window / snow_show_window；本服务对已知冻结目标会拒绝（TARGET_FROZEN_WINDOW_UNSAFE），"
    "请先解冻或使用 snow_restore_all / snow_hide_all（先隐藏后冻结、先解冻后显示）。"
    "若无法确认目标是否已被本会话之外冻结，先确认状态或先解冻，再使用组合工具，避免直接对冻结进程操作窗口。"
)


class JsonRpcError(Exception):
    def __init__(self, code: int, message: str, data: Optional[Any] = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


def _target_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "pid": {
                "type": "integer",
                "minimum": 1,
                "maximum": 4294967295,
                "description": "目标进程 PID；与 name 必须二选一。",
            },
            "name": {
                "type": "string",
                "minLength": 1,
                "maxLength": 260,
                "description": "目标进程可执行文件名；必须精确全匹配且全系统唯一（大小写不敏感，可省略 .exe）。与 pid 必须二选一。",
            },
        },
        "oneOf": [
            {"required": ["pid"]},
            {"required": ["name"]},
        ],
        "additionalProperties": False,
    }


TOOLS: list[dict[str, Any]] = [
    {
        "name": "hfc_status",
        "description": (
            "检查 HFComponents task 通道状态：目录是否存在、当前进程是否有写权限、"
            "HFComponents/雪藏是否已安装、监听 pythonw 是否运行、使用的后端与格式说明"
            "（仅格式一 '<PID><标记>'，禁用 Python 代码 exec）、本次会话已跟踪的冻结目标。"
            "不提交 task、无进程变更；仅做临时写权限探针并追加审计记录。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "list_processes",
        "description": (
            "只读列出可操作的候选进程：pid、名称、可执行路径、是否有顶层窗口及标题、工作集内存、父 PID。"
            "支持按进程名子串过滤（大小写不敏感）。自动排除系统关键进程、雪藏自身组件、"
            "HFComponents 目录下的 python/pythonw、本 MCP 服务自身及其父进程链。"
            "窗口枚举忽略 IME/Tk 隐藏辅助窗口（如 MSCTFIME UI、Default IME、TtkMonitorWindow）。"
            "按有顶层窗口优先、内存降序排序，默认最多 50 条（上限 200）。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "可选的进程名子串过滤条件（大小写不敏感），例如 'steam'。",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 200,
                    "default": 50,
                    "description": "返回条数上限，1-200，默认 50。",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "snow_freeze",
        "description": (
            "冻结（挂起）目标进程：通过 HFComponents task 文件格式一写入 '<PID>!' 并等待消费确认。"
            "用 pid 或 name 指定其一；name 必须精确全匹配且唯一，同名多进程会返回歧义错误与候选 pid，不猜测。"
            "受保护进程（系统关键进程、雪藏自身、HFComponents python/pythonw、MCP 自身及父进程链）会被拒绝。"
        ),
        "inputSchema": _target_schema(),
    },
    {
        "name": "snow_unfreeze",
        "description": (
            "解冻（恢复）目标进程：通过 HFComponents task 文件格式一写入 '<PID>%' 并等待消费确认。"
            "用 pid 或 name 指定其一；name 必须精确全匹配且唯一。受保护进程会被拒绝。"
        ),
        "inputSchema": _target_schema(),
    },
    {
        "name": "snow_hide_window",
        "description": (
            "隐藏目标进程的顶层窗口：写入 '<PID>-' 并等待消费确认。"
            "用 pid 或 name 指定其一；name 必须精确全匹配且唯一。"
            "目标没有顶层窗口时返回结构化 NO_WINDOW 错误。受保护进程会被拒绝。"
            "禁止对已冻结进程直接隐藏：上游对冻结窗口调用 ShowWindow 会阻塞 task 轮询；"
            "若目标已在本会话被冻结（snow_freeze/snow_hide_all），将拒绝并返回 TARGET_FROZEN_WINDOW_UNSAFE，"
            "请先 snow_unfreeze 或改用 snow_restore_all/snow_hide_all。若目标可能已被本会话之外冻结，先确认状态或先解冻。"
        ),
        "inputSchema": _target_schema(),
    },
    {
        "name": "snow_show_window",
        "description": (
            "显示目标进程的顶层窗口：写入 '<PID>+' 并等待消费确认。"
            "用 pid 或 name 指定其一；name 必须精确全匹配且唯一。"
            "目标没有顶层窗口时返回结构化 NO_WINDOW 错误。受保护进程会被拒绝。"
            "禁止对已冻结进程直接显示：上游对冻结窗口调用 ShowWindow 会阻塞 task 轮询；"
            "若目标已在本会话被冻结，将拒绝并返回 TARGET_FROZEN_WINDOW_UNSAFE，请改用 snow_restore_all（先解冻后显示）。"
            "若目标可能已被本会话之外冻结，先确认状态或先解冻。"
        ),
        "inputSchema": _target_schema(),
    },
    {
        "name": "snow_hide_all",
        "description": (
            "组合操作：对同一目标先隐藏顶层窗口（'-'），确认后再冻结（'!'），复用同一底层 task 通道实现；"
            "此顺序避免上游对已冻结窗口调用 ShowWindow 时阻塞 task 轮询。"
            "若目标没有顶层窗口，冻结仍生效，结果中会明确标记隐藏已跳过（NO_WINDOW）。"
            "若目标已在本会话冻结，调用会幂等跳过（idempotent_skip=true，不再下发 '-' 或 '!'）。"
            "若无法确认目标是否已被本会话之外冻结，不要直接隐藏已冻结进程，先确认状态或先解冻。"
            "用 pid 或 name 指定其一；name 必须精确全匹配且唯一。受保护进程会被拒绝。"
        ),
        "inputSchema": _target_schema(),
    },
    {
        "name": "snow_restore_all",
        "description": (
            "组合操作：对同一目标先解冻（'%'），确认后再显示窗口（'+'），复用同一底层 task 通道实现；"
            "此顺序避免对已冻结窗口调用 ShowWindow 阻塞 task 轮询。"
            "若目标没有顶层窗口，解冻仍生效，结果中会明确标记显示已跳过（NO_WINDOW）。"
            "用 pid 或 name 指定其一；name 必须精确全匹配且唯一。受保护进程会被拒绝。"
        ),
        "inputSchema": _target_schema(),
    },
]

TOOL_NAMES = frozenset(tool["name"] for tool in TOOLS)


def _error_response(request_id: Any, code: int, message: str, data: Optional[Any] = None) -> dict[str, Any]:
    response: dict[str, Any] = {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message},
    }
    if data is not None:
        response["error"]["data"] = data
    return response


def _tool_result(payload: dict[str, Any], is_error: bool) -> dict[str, Any]:
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
            }
        ],
        "isError": bool(is_error),
    }


def _reject_unknown_arguments(args: dict[str, Any], allowed: set[str]) -> None:
    unknown = sorted(set(args) - allowed)
    if unknown:
        raise JsonRpcError(INVALID_PARAMS, f"Invalid params: unknown argument(s): {', '.join(unknown)}")


def _validate_target_arguments(args: dict[str, Any]) -> dict[str, Optional[Any]]:
    _reject_unknown_arguments(args, {"pid", "name"})
    has_pid = "pid" in args
    has_name = "name" in args
    if has_pid == has_name:
        raise JsonRpcError(INVALID_PARAMS, "Invalid params: 必须且只能提供 pid 或 name 之一")
    if has_pid:
        pid = args["pid"]
        if isinstance(pid, bool) or not isinstance(pid, int) or pid < 1 or pid > 0xFFFFFFFF:
            raise JsonRpcError(INVALID_PARAMS, "Invalid params: pid 必须是 1 到 4294967295 之间的整数")
        return {"pid": pid, "name": None}
    name = args["name"]
    if not isinstance(name, str) or not name.strip():
        raise JsonRpcError(INVALID_PARAMS, "Invalid params: name 必须是非空字符串")
    if len(name.strip()) > 260:
        raise JsonRpcError(INVALID_PARAMS, "Invalid params: name 长度不得超过 260 个字符")
    return {"pid": None, "name": name.strip()}


def _validate_list_arguments(args: dict[str, Any]) -> tuple[Optional[str], int]:
    _reject_unknown_arguments(args, {"query", "limit"})
    if "query" in args:
        query = args["query"]
        if not isinstance(query, str):
            raise JsonRpcError(INVALID_PARAMS, "Invalid params: query 必须是字符串")
    else:
        query = None
    limit = args.get("limit", 50)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 200:
        raise JsonRpcError(INVALID_PARAMS, "Invalid params: limit 必须是 1 到 200 之间的整数")
    return query, limit


class McpStdioServer:
    """MCP stdio JSON-RPC 2.0 服务（每行一条 JSON 消息）。"""

    def __init__(self, service: Optional[core.FreezerService] = None, stderr: Optional[Any] = None):
        self.service = service if service is not None else core.FreezerService()
        self.stderr = stderr if stderr is not None else sys.stderr
        self.initialized = False
        self.protocol_version: Optional[str] = None

    def _log(self, text: str) -> None:
        try:
            self.stderr.write(text.rstrip("\n") + "\n")
            self.stderr.flush()
        except Exception:
            pass

    def _handle_notification(self, method: str, params: dict[str, Any]) -> None:
        if method == "notifications/initialized":
            self.initialized = True
        return None

    def _initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        requested = params.get("protocolVersion")
        if requested is None:
            negotiated = LATEST_PROTOCOL_VERSION
        elif not isinstance(requested, str):
            raise JsonRpcError(INVALID_PARAMS, "Invalid params: protocolVersion must be a string")
        elif requested in SUPPORTED_PROTOCOL_VERSIONS:
            negotiated = requested
        else:
            negotiated = LATEST_PROTOCOL_VERSION
        self.protocol_version = negotiated
        return {
            "protocolVersion": negotiated,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": core.SERVER_NAME, "version": core.SERVER_VERSION},
            "instructions": INSTRUCTIONS,
        }

    def _tools_call(self, params: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        if not isinstance(name, str) or not name:
            raise JsonRpcError(INVALID_PARAMS, "Invalid params: tools/call 需要字符串 name")
        arguments = params.get("arguments", {})
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise JsonRpcError(INVALID_PARAMS, "Invalid params: arguments 必须是对象")
        if name not in TOOL_NAMES:
            raise JsonRpcError(INVALID_PARAMS, f"Unknown tool: {name}")

        call: Callable[[], dict[str, Any]]
        if name == "hfc_status":
            _reject_unknown_arguments(arguments, set())
            call = self.service.status
        elif name == "list_processes":
            query, limit = _validate_list_arguments(arguments)
            call = lambda: self.service.list_processes(query=query, limit=limit)
        else:
            target = _validate_target_arguments(arguments)
            pid = target["pid"]
            proc_name = target["name"]
            handlers: dict[str, Callable[[], dict[str, Any]]] = {
                "snow_freeze": lambda: self.service.freeze(pid=pid, name=proc_name),
                "snow_unfreeze": lambda: self.service.unfreeze(pid=pid, name=proc_name),
                "snow_hide_window": lambda: self.service.hide_window(pid=pid, name=proc_name),
                "snow_show_window": lambda: self.service.show_window(pid=pid, name=proc_name),
                "snow_hide_all": lambda: self.service.hide_all(pid=pid, name=proc_name),
                "snow_restore_all": lambda: self.service.restore_all(pid=pid, name=proc_name),
            }
            call = handlers[name]

        try:
            result = call()
        except core.HfcError as exc:
            return _tool_result({"ok": False, "error": exc.to_dict()}, is_error=True)
        except Exception as exc:
            self._log(traceback.format_exc())
            return _tool_result(
                {
                    "ok": False,
                    "error": {
                        "code": "INTERNAL_ERROR",
                        "message": f"工具执行发生内部错误: {type(exc).__name__}: {exc}",
                        "details": {"tool": name},
                    },
                },
                is_error=True,
            )
        if not isinstance(result, dict):
            return _tool_result(
                {
                    "ok": False,
                    "error": {"code": "INTERNAL_ERROR", "message": "工具返回值不是 JSON 对象"},
                },
                is_error=True,
            )
        return _tool_result({"ok": True, **result}, is_error=False)

    def _handle_request(self, method: str, params: dict[str, Any]) -> Any:
        if method == "initialize":
            return self._initialize(params)
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": TOOLS}
        if method == "tools/call":
            return self._tools_call(params)
        raise JsonRpcError(METHOD_NOT_FOUND, f"Method not found: {method}")

    def process_line(self, line: str) -> Optional[dict[str, Any]]:
        try:
            message = json.loads(line)
        except (json.JSONDecodeError, TypeError):
            return _error_response(None, PARSE_ERROR, "Parse error")
        if not isinstance(message, dict):
            return _error_response(None, INVALID_REQUEST, "Invalid Request")

        has_id = "id" in message
        message_id = message.get("id")
        if isinstance(message_id, (dict, list, bool)):
            return _error_response(
                None,
                INVALID_REQUEST,
                "Invalid Request: id must be a string, number, or null",
            )
        try:
            if message.get("jsonrpc") != "2.0":
                raise JsonRpcError(INVALID_REQUEST, "Invalid Request: jsonrpc must be '2.0'")
            method = message.get("method")
            if not isinstance(method, str) or not method:
                raise JsonRpcError(INVALID_REQUEST, "Invalid Request: method must be a non-empty string")
            params = message.get("params")
            if params is not None and not isinstance(params, dict):
                raise JsonRpcError(INVALID_PARAMS, "Invalid params: params must be an object")
            params = params if params is not None else {}
            if not has_id:
                self._handle_notification(method, params)
                return None
            result = self._handle_request(method, params)
            return {"jsonrpc": "2.0", "id": message_id, "result": result}
        except JsonRpcError as exc:
            if not has_id:
                return None
            return _error_response(message_id, exc.code, exc.message, exc.data)
        except Exception as exc:
            self._log(traceback.format_exc())
            if not has_id:
                return None
            return _error_response(
                message_id,
                INTERNAL_ERROR,
                "Internal error",
                {"type": type(exc).__name__, "message": str(exc)},
            )

    def serve(self, stdin: Optional[Any] = None, stdout: Optional[Any] = None) -> int:
        input_stream = stdin if stdin is not None else getattr(sys.stdin, "buffer", sys.stdin)
        output_stream = stdout if stdout is not None else getattr(sys.stdout, "buffer", sys.stdout)
        while True:
            raw = input_stream.readline()
            if raw == b"" or raw == "":
                break
            if isinstance(raw, bytes):
                try:
                    line = raw.decode("utf-8")
                except UnicodeDecodeError:
                    self._write_response(
                        output_stream, _error_response(None, PARSE_ERROR, "Parse error: invalid UTF-8")
                    )
                    continue
            else:
                line = raw
            line = line.strip()
            if not line:
                continue
            response = self.process_line(line)
            if response is not None:
                self._write_response(output_stream, response)
        return 0

    @staticmethod
    def _write_response(stream: Any, response: dict[str, Any]) -> None:
        if hasattr(stream, "buffer"):
            stream = stream.buffer
        data = json.dumps(response, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
        stream.write(data)
        stream.flush()


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hsfreezer-plus-mcp",
        description="HsFreezer-plus MCP stdio server（零第三方依赖）",
    )
    parser.add_argument("--version", action="version", version=f"{core.SERVER_NAME} {core.SERVER_VERSION}")
    parser.parse_args(argv)
    server = McpStdioServer()
    try:
        return server.serve()
    except KeyboardInterrupt:
        return 0
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
