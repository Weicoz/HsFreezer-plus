#!/usr/bin/env python3
"""HsFreezer-plus CLI（与 MCP tools 共用同一核心库）。

每次调用都是短生命周期进程，不启动常驻服务或后台守护进程。
用法：
    python -m mcp_server.cli --json status
    python snowctl.py freeze 1234
    python snowctl.py list --query steam --limit 20
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Optional

try:
    from . import hfsfreezer as core
except ImportError:  # 直接执行 mcp_server/cli.py
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from mcp_server import hfsfreezer as core

EXIT_OK = 0
EXIT_INTERNAL = 1
EXIT_USAGE = 2
EXIT_TARGET = 3
EXIT_PROTECTED = 4
EXIT_CHANNEL = 5
EXIT_AUDIT = 6

ERROR_EXIT_CODES: dict[str, int] = {
    "INVALID_ARGUMENTS": EXIT_USAGE,
    "INVALID_PID": EXIT_USAGE,
    "INVALID_MARKER": EXIT_USAGE,
    "INVALID_TASK_PAYLOAD": EXIT_USAGE,
    "PROCESS_NOT_FOUND": EXIT_TARGET,
    "AMBIGUOUS_PROCESS_NAME": EXIT_TARGET,
    "NO_WINDOW": EXIT_TARGET,
    "TARGET_FROZEN_WINDOW_UNSAFE": EXIT_TARGET,
    "PROTECTED_PROCESS": EXIT_PROTECTED,
    "TASK_DIR_NOT_FOUND": EXIT_CHANNEL,
    "TASK_ALREADY_PENDING": EXIT_CHANNEL,
    "TASK_WRITE_DENIED": EXIT_CHANNEL,
    "TASK_WRITE_FAILED": EXIT_CHANNEL,
    "TASK_NOT_CONSUMED": EXIT_CHANNEL,
    "PROCESS_SNAPSHOT_FAILED": EXIT_CHANNEL,
    "UNSUPPORTED_PLATFORM": EXIT_CHANNEL,
    "AUDIT_LOG_FAILED": EXIT_AUDIT,
}


def exit_code_for_error(code: str) -> int:
    return ERROR_EXIT_CODES.get(code, EXIT_INTERNAL)


class CliUsageError(Exception):
    def __init__(self, message: str, usage: Optional[str] = None):
        super().__init__(message)
        self.message = message
        self.usage = usage


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise CliUsageError(message, self.format_usage())


def _add_json_flag(parser: argparse.ArgumentParser, *, suppress_default: bool) -> None:
    kwargs: dict[str, Any] = {
        "action": "store_true",
        "help": "输出机器可读 JSON（成功与错误都写到 stdout）",
    }
    if suppress_default:
        kwargs["default"] = argparse.SUPPRESS
    parser.add_argument("--json", "-j", **kwargs)


def build_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="snowctl",
        description="HsFreezer-plus CLI：通过 HFComponents task 格式一控制冻结/解冻与窗口隐藏/显示（短生命周期进程，无常驻服务）",
    )
    _add_json_flag(parser, suppress_default=False)
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    p_status = sub.add_parser("status", help="检查 HFComponents task 通道与雪藏状态")
    _add_json_flag(p_status, suppress_default=True)

    p_list = sub.add_parser("list", help="只读列出候选进程")
    _add_json_flag(p_list, suppress_default=True)
    p_list.add_argument("--query", default=None, help="按进程名子串过滤（大小写不敏感）")
    p_list.add_argument("--limit", type=int, default=50, help="返回条数上限 1-200，默认 50")

    target_specs = [
        ("freeze", "冻结（挂起）目标进程，写入 '<PID>!'"),
        ("unfreeze", "解冻（恢复）目标进程，写入 '<PID>%%'"),
        ("hide-window", "隐藏目标进程顶层窗口，写入 '<PID>-'"),
        ("show-window", "显示目标进程顶层窗口，写入 '<PID>+'"),
        ("hide-all", "组合：先隐藏窗口再冻结（复用同一底层实现）"),
        ("restore-all", "组合：先解冻再显示窗口（复用同一底层实现）"),
    ]
    for name, help_text in target_specs:
        p_target = sub.add_parser(name, help=help_text)
        _add_json_flag(p_target, suppress_default=True)
        p_target.add_argument(
            "target",
            help="目标：ASCII 纯数字按 PID 解析；否则按进程名精确全匹配且唯一（可省略 .exe，大小写不敏感）",
        )
    return parser


def _parse_target(target: str) -> dict[str, Any]:
    value = (target or "").strip()
    if not value:
        raise core.HfcError("INVALID_ARGUMENTS", "target 不能为空")
    if value.isascii() and value.isdigit():
        pid = int(value)
        if pid < 1 or pid > 0xFFFFFFFF:
            raise core.HfcError("INVALID_ARGUMENTS", "PID 必须是 1 到 4294967295 之间的整数")
        return {"pid": pid, "name": None}
    if not value.isascii() and value.isnumeric():
        raise core.HfcError("INVALID_ARGUMENTS", "PID 必须是 ASCII 十进制数字；不接受非 ASCII 数字字符")
    if len(value) > 260:
        raise core.HfcError("INVALID_ARGUMENTS", "进程名长度不得超过 260 个字符")
    return {"pid": None, "name": value}


def _run(args: argparse.Namespace) -> dict[str, Any]:
    service = core.FreezerService()
    command = args.command
    if command == "status":
        return service.status()
    if command == "list":
        return service.list_processes(query=args.query, limit=args.limit)
    target = _parse_target(args.target)
    if command == "freeze":
        return service.freeze(**target)
    if command == "unfreeze":
        return service.unfreeze(**target)
    if command == "hide-window":
        return service.hide_window(**target)
    if command == "show-window":
        return service.show_window(**target)
    if command == "hide-all":
        return service.hide_all(**target)
    if command == "restore-all":
        return service.restore_all(**target)
    raise core.HfcError("INVALID_ARGUMENTS", f"未知命令: {command}")


def _target_line(target: dict[str, Any]) -> str:
    return f"PID {target.get('pid')} ({target.get('name')})"


def _window_word(view: dict[str, Any]) -> str:
    if view.get("window_visible"):
        return "visible"
    if view.get("has_window"):
        return "hidden"
    return "none"


def _bool(value: Any) -> str:
    return "true" if value else "false"


def format_human(command: str, payload: dict[str, Any]) -> str:
    if command == "status":
        lines = [
            f"task_dir: {payload['task_dir']}",
            f"dir_exists: {_bool(payload['dir_exists'])}",
            f"writable: {_bool(payload['writable'])}",
            f"write_error: {payload['write_error']}",
            f"task_pending: {_bool(payload['task_pending'])}",
            f"hfcomponents_installed: {_bool(payload['hfcomponents_installed'])}",
            f"watcher_running: {_bool(payload['watcher_running'])} (pids: {payload['watcher_pids']})",
            f"hsfreezer_installed: {_bool(payload['hsfreezer_installed'])}",
            f"ready_for_tasks: {_bool(payload['ready_for_tasks'])}",
            "backend: HFComponents task-file channel（仅格式一 '<PID><标记>'；格式二 python exec 已禁用）",
            f"audit_log: {payload['audit_log']}",
            f"tracked_targets: {len(payload['tracked_targets'])}",
        ]
        for item in payload["tracked_targets"]:
            lines.append(
                f"  - {_target_line(item)} frozen_at={item.get('frozen_at')} "
                f"hidden_by_mcp={_bool(item.get('hidden_by_mcp'))} "
                f"window_visible={_bool(item.get('window_visible'))} alive={_bool(item.get('alive'))}"
            )
        return "\n".join(lines)
    if command == "list":
        lines = ["PID\tNAME\tMEM(MB)\tWINDOW\tTITLE\tEXE"]
        for proc in payload["processes"]:
            memory = "" if proc["memory_mb"] is None else str(proc["memory_mb"])
            title = (proc.get("window_title") or "").replace("\t", " ")
            exe = proc.get("exe") or ""
            lines.append(
                f"{proc['pid']}\t{proc['name']}\t{memory}\t{_window_word(proc)}\t{title}\t{exe}"
            )
        lines.append(
            f"matched={payload['matched']} returned={payload['returned']} truncated={payload['truncated']} limit={payload['limit']}"
        )
        return "\n".join(lines)

    target = payload.get("target", {})
    if command == "freeze":
        step = payload["freeze"]
        return (
            f"[OK] freeze {_target_line(target)} marker='{step['marker']}' "
            f"consumed={step['task']['elapsed_ms']}ms tracked={_bool(step['tracked'])}"
        )
    if command == "unfreeze":
        step = payload["unfreeze"]
        return (
            f"[OK] unfreeze {_target_line(target)} marker='{step['marker']}' "
            f"consumed={step['task']['elapsed_ms']}ms was_tracked={_bool(step['was_tracked'])}"
        )
    if command in ("hide-window", "show-window"):
        step = payload["hide_window"] if command == "hide-window" else payload["show_window"]
        return (
            f"[OK] {command} {_target_line(target)} applied={_bool(step['applied'])} "
            f"windows={step.get('windows_found')} consumed={step['task']['elapsed_ms']}ms"
        )
    if command == "hide-all":
        if payload.get("idempotent_skip"):
            return (
                f"[OK] hide-all {_target_line(target)} idempotent_skip=true "
                f"frozen={_bool(payload['frozen'])} hidden={_bool(payload['hidden'])} "
                f"({payload['hide_window'].get('code')})"
            )
        step = payload["hide_window"]
        if step.get("applied"):
            window_part = f"hidden=true windows={step.get('windows_found')}"
        else:
            window_part = f"hidden=false ({step.get('code')}: {step.get('message')})"
        freeze_task = payload["freeze"].get("task") or {}
        freeze_elapsed = freeze_task.get("elapsed_ms", "n/a")
        return (
            f"[OK] hide-all {_target_line(target)} frozen={_bool(payload['frozen'])} {window_part} "
            f"freeze_consumed={freeze_elapsed}ms"
        )
    if command == "restore-all":
        step = payload["show_window"]
        if step.get("applied"):
            window_part = f"window_shown=true windows={step.get('windows_found')}"
        else:
            window_part = f"window_shown=false ({step.get('code')}: {step.get('message')})"
        return (
            f"[OK] restore-all {_target_line(target)} restored={_bool(payload['restored'])} {window_part} "
            f"unfreeze_consumed={payload['unfreeze']['task']['elapsed_ms']}ms"
        )
    return json.dumps(payload, ensure_ascii=True, indent=2)


def _emit_error(error_dict: dict[str, Any], *, json_mode: bool, code: int) -> int:
    if json_mode:
        payload = {"ok": False, "error": error_dict}
        print(json.dumps(payload, ensure_ascii=True, indent=2))
    else:
        print(f"错误 [{error_dict['code']}]: {error_dict['message']}", file=sys.stderr)
        details = error_dict.get("details") or {}
        if details:
            print(f"details: {json.dumps(details, ensure_ascii=True, sort_keys=True)}", file=sys.stderr)
    return code


def main(argv: Optional[list[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    json_mode_hint = any(arg in ("--json", "-j") for arg in raw_argv)
    parser = build_parser()
    try:
        args = parser.parse_args(raw_argv)
    except CliUsageError as exc:
        error = {
            "code": "INVALID_ARGUMENTS",
            "message": exc.message,
            "details": {"usage": (exc.usage or "").strip()},
        }
        if not json_mode_hint and exc.usage:
            print(exc.usage.rstrip(), file=sys.stderr)
        return _emit_error(error, json_mode=json_mode_hint, code=EXIT_USAGE)
    except SystemExit as exc:  # --help / --version
        code = exc.code
        if code is None:
            return EXIT_OK
        return int(code) if isinstance(code, int) else EXIT_OK

    json_mode = bool(getattr(args, "json", False))
    try:
        result = _run(args)
    except core.HfcError as exc:
        return _emit_error(exc.to_dict(), json_mode=json_mode, code=exit_code_for_error(exc.code))
    except Exception as exc:  # 不静默吞异常
        error = {
            "code": "INTERNAL_ERROR",
            "message": f"CLI 内部错误: {type(exc).__name__}: {exc}",
            "details": {"command": getattr(args, "command", None)},
        }
        return _emit_error(error, json_mode=json_mode, code=EXIT_INTERNAL)

    payload = {"ok": True, **result}
    if json_mode:
        print(json.dumps(payload, ensure_ascii=True, indent=2))
    else:
        print(format_human(args.command, payload))
    return EXIT_OK
if __name__ == "__main__":
    raise SystemExit(main())
