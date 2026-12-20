#!/usr/bin/env python3
"""MCP stdio 全链路实机金丝雀（只针对本脚本自建的无害测试进程）。

用法：
    python tests/canary_real.py [--evidence-out PATH]

注意：本脚本会向真实 HFComponents task 文件通道写入格式一 '<PID><标记>'。
所有变更操作都强制断言目标 PID 等于本脚本刚启动的子进程 PID，绝不触碰其它进程。
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.canary_support import (  # noqa: E402
    McpStdioClient,
    create_target_workspace,
    read_heartbeat,
    start_target,
    wait_heartbeat,
    wait_heartbeat_advance,
    wait_win32_visible,
    win32_pid_has_visible_window,
    write_evidence,
)

MUTATING_TOOLS = {
    "snow_freeze",
    "snow_unfreeze",
    "snow_hide_window",
    "snow_show_window",
    "snow_hide_all",
    "snow_restore_all",
}


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="HsFreezer-plus MCP stdio real canary")
    parser.add_argument("--evidence-out", default=None)
    args = parser.parse_args(argv)

    stamp = time.strftime("%Y%m%d-%H%M%S")
    evidence_path = (
        Path(args.evidence_out)
        if args.evidence_out
        else Path(tempfile.gettempdir()) / f"hsfreezer-plus-mcp-canary-{stamp}.json"
    )

    workdir, target_script, heartbeat = create_target_workspace()
    target = start_target(target_script, heartbeat, with_window=True)
    target_pid = target.pid
    transcript: list[dict[str, Any]] = []
    evidence: dict[str, Any] = {
        "kind": "mcp-stdio-real-canary",
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "target_pid": target_pid,
        "target_exe": sys.executable,
        "task_dir_env_override": os.environ.get("HFC_TASK_DIR"),
        "transcript": transcript,
    }
    client: Optional[McpStdioClient] = None
    try:
        def rpc(label: str, method: str, params: Optional[dict[str, Any]] = None) -> dict[str, Any]:
            assert client is not None
            response = client.request(method, params)
            transcript.append(
                {
                    "label": label,
                    "request": client.last_request,
                    "response": response,
                }
            )
            if "error" in response:
                raise AssertionError(f"{label} JSON-RPC error: {response['error']}")
            return response

        def call_tool(label: str, name: str, arguments: dict[str, Any], *, expect_error: bool = False):
            if name in MUTATING_TOOLS:
                if arguments.get("pid") != target_pid or "name" in arguments:
                    raise AssertionError(f"canary 安全护栏拒绝非自建目标: {name} {arguments}")
            response = rpc(label, "tools/call", {"name": name, "arguments": arguments})
            result = response["result"]
            payload = json.loads(result["content"][0]["text"])
            is_error = bool(result["isError"])
            if expect_error and not is_error:
                raise AssertionError(f"{label} 预期 isError=true，实际=false: {payload}")
            if not expect_error and is_error:
                raise AssertionError(f"{label} 失败: {payload}")
            return payload, is_error

        def find_target_in_list(payload: dict[str, Any]) -> dict[str, Any]:
            for proc in payload["processes"]:
                if proc["pid"] == target_pid:
                    return proc
            raise AssertionError(f"list_processes 未返回目标 PID {target_pid}: {payload}")

        client = McpStdioClient()
        init = rpc(
            "initialize",
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "hsfreezer-plus-canary", "version": "1.0"},
            },
        )["result"]
        transcript.append(
            {
                "label": "notifications/initialized",
                "notification": client.notify("notifications/initialized"),
            }
        )
        tools_response = rpc("tools/list", "tools/list", {})["result"]
        tool_names = [tool["name"] for tool in tools_response["tools"]]
        evidence["initialize"] = {
            "protocolVersion": init["protocolVersion"],
            "serverInfo": init["serverInfo"],
        }
        evidence["tools"] = tool_names

        status_payload, _ = call_tool("hfc_status-before", "hfc_status", {})
        evidence["status_before"] = {
            "task_dir": status_payload["task_dir"],
            "dir_exists": status_payload["dir_exists"],
            "writable": status_payload["writable"],
            "hfcomponents_installed": status_payload["hfcomponents_installed"],
            "watcher_running": status_payload["watcher_running"],
            "watcher_pids": status_payload["watcher_pids"],
            "hsfreezer_installed": status_payload["hsfreezer_installed"],
            "ready_for_tasks": status_payload["ready_for_tasks"],
            "task_pending": status_payload["task_pending"],
            "audit_log": status_payload["audit_log"],
        }
        if not status_payload["ready_for_tasks"]:
            raise AssertionError(f"HFComponents task 通道未就绪: {evidence['status_before']}")

        ticker_before = wait_heartbeat(heartbeat, minimum=3, timeout=8.0)
        deadline = time.time() + 5.0
        while time.time() < deadline and not win32_pid_has_visible_window(target_pid):
            time.sleep(0.05)
        visible_before = win32_pid_has_visible_window(target_pid)
        list_before, _ = call_tool(
            "list_processes-before", "list_processes", {"query": "python", "limit": 200}
        )
        target_before = find_target_in_list(list_before)
        evidence["target_before"] = {
            "pid": target_before["pid"],
            "name": target_before["name"],
            "exe": target_before["exe"],
            "has_window": target_before["has_window"],
            "window_visible": target_before["window_visible"],
            "window_title": target_before["window_title"],
            "win32_visible_probe": visible_before,
            "heartbeat_ticker": ticker_before,
        }
        if not visible_before or not target_before["window_visible"]:
            raise AssertionError(f"测试进程窗口未就绪: {evidence['target_before']}")

        # 1) 真实 freeze / unfreeze 金丝雀
        freeze_payload, _ = call_tool("snow_freeze", "snow_freeze", {"pid": target_pid})
        freeze_elapsed = freeze_payload["freeze"]["task"]["elapsed_ms"]
        time.sleep(0.4)
        frozen_a, line_a = read_heartbeat(heartbeat)
        time.sleep(1.3)
        frozen_b, line_b = read_heartbeat(heartbeat)
        evidence["freeze"] = {
            "task": freeze_payload["freeze"]["task"],
            "heartbeat_during": {"first": frozen_a, "second": frozen_b, "stalled": frozen_a == frozen_b},
        }
        if frozen_a is None or frozen_a != frozen_b:
            raise AssertionError(f"冻结期间心跳未停止: {evidence['freeze']}")

        # 冻结态危险窗口操作必须被服务层拒绝，不向下游下发 '-'，避免阻塞 watcher
        unsafe_payload, unsafe_is_error = call_tool(
            "snow_hide_window-frozen-rejected",
            "snow_hide_window",
            {"pid": target_pid},
            expect_error=True,
        )
        unsafe_code = (unsafe_payload.get("error") or {}).get("code")
        evidence["frozen_window_rejected"] = {
            "isError": unsafe_is_error,
            "error": unsafe_payload.get("error"),
        }
        if unsafe_code != "TARGET_FROZEN_WINDOW_UNSAFE":
            raise AssertionError(f"冻结后 hide 未被拒绝: {evidence['frozen_window_rejected']}")

        unfreeze_payload, _ = call_tool("snow_unfreeze", "snow_unfreeze", {"pid": target_pid})
        resumed_ticker = wait_heartbeat_advance(heartbeat, frozen_b, timeout=6.0)
        evidence["unfreeze"] = {
            "task": unfreeze_payload["unfreeze"]["task"],
            "heartbeat_resumed": {"from": frozen_b, "to": resumed_ticker, "resumed": True},
        }
        evidence["heartbeat_lines"] = {"stalled": line_a == line_b, "last_before_unfreeze": line_b}

        # 2) 窗口隐藏 / 显示（通过真实 task 标记 - / +）
        hide_payload, _ = call_tool("snow_hide_window", "snow_hide_window", {"pid": target_pid})
        hidden_ok = wait_win32_visible(target_pid, False, timeout=4.0)
        win32_actual_after_hide = win32_pid_has_visible_window(target_pid)
        hide_titles = hide_payload["hide_window"].get("window_titles", [])
        hide_windows_found = hide_payload["hide_window"].get("windows_found")
        time.sleep(0.3)
        list_hidden, _ = call_tool(
            "list_processes-hidden", "list_processes", {"query": "python", "limit": 200}
        )
        target_hidden = find_target_in_list(list_hidden)
        evidence["hide_window"] = {
            "task": hide_payload["hide_window"]["task"],
            "hidden_ok": hidden_ok,
            "win32_visible_actual_after_hide": win32_actual_after_hide,
            "windows_found": hide_windows_found,
            "window_titles": hide_titles,
            "list_after_hide": {
                "has_window": target_hidden["has_window"],
                "window_visible": target_hidden["window_visible"],
                "window_title": target_hidden["window_title"],
            },
        }
        helper_titles = {"msctfime ui", "default ime", "ttkmonitorwindow"}
        if any((title or "").strip().lower() in helper_titles for title in hide_titles):
            raise AssertionError(f"隐藏窗口结果包含 IME/Tk 辅助窗口: {hide_titles}")
        if (
            not hidden_ok
            or win32_actual_after_hide
            or target_hidden["window_visible"]
            or not hide_windows_found
        ):
            raise AssertionError(f"隐藏窗口后仍可见: {evidence['hide_window']}")

        show_payload, _ = call_tool("snow_show_window", "snow_show_window", {"pid": target_pid})
        shown_ok = wait_win32_visible(target_pid, True, timeout=4.0)
        win32_actual_after_show = win32_pid_has_visible_window(target_pid)
        show_titles = show_payload["show_window"].get("window_titles", [])
        show_windows_found = show_payload["show_window"].get("windows_found")
        time.sleep(0.3)
        list_shown, _ = call_tool(
            "list_processes-shown", "list_processes", {"query": "python", "limit": 200}
        )
        target_shown = find_target_in_list(list_shown)
        evidence["show_window"] = {
            "task": show_payload["show_window"]["task"],
            "shown_ok": shown_ok,
            "win32_visible_actual_after_show": win32_actual_after_show,
            "windows_found": show_windows_found,
            "window_titles": show_titles,
            "list_after_show": {
                "has_window": target_shown["has_window"],
                "window_visible": target_shown["window_visible"],
                "window_title": target_shown["window_title"],
            },
        }
        if any((title or "").strip().lower() in helper_titles for title in show_titles):
            raise AssertionError(f"显示窗口结果包含 IME/Tk 辅助窗口: {show_titles}")
        if (
            not shown_ok
            or not win32_actual_after_show
            or not target_shown["window_visible"]
            or not show_windows_found
        ):
            raise AssertionError(f"显示窗口后仍不可见: {evidence['show_window']}")

        # 3) 组合工具 hide_all / restore_all
        before_combo = wait_heartbeat_advance(heartbeat, resumed_ticker, timeout=5.0)
        hide_all_payload, _ = call_tool("snow_hide_all", "snow_hide_all", {"pid": target_pid})
        wait_win32_visible(target_pid, False, timeout=4.0)
        time.sleep(0.4)
        combo_frozen_a, _ = read_heartbeat(heartbeat)
        time.sleep(1.2)
        combo_frozen_b, _ = read_heartbeat(heartbeat)
        combo_visible_hidden = win32_pid_has_visible_window(target_pid)
        restore_all_payload, _ = call_tool("snow_restore_all", "snow_restore_all", {"pid": target_pid})
        combo_resumed = wait_heartbeat_advance(heartbeat, combo_frozen_b or before_combo, timeout=6.0)
        combo_visible_shown = wait_win32_visible(target_pid, True, timeout=4.0)
        evidence["combo"] = {
            "hide_all_task": hide_all_payload["freeze"]["task"],
            "hide_all_hide": hide_all_payload["hide_window"]["task"],
            "hide_all_frozen": hide_all_payload["frozen"],
            "hide_all_hidden": hide_all_payload["hidden"],
            "heartbeat_stalled": combo_frozen_a == combo_frozen_b,
            "visible_while_hidden": combo_visible_hidden,
            "restore_all_unfreeze": restore_all_payload["unfreeze"]["task"],
            "restore_all_show": restore_all_payload["show_window"]["task"],
            "restore_all_restored": restore_all_payload["restored"],
            "heartbeat_resumed_from": combo_frozen_b,
            "heartbeat_resumed_to": combo_resumed,
            "visible_after_restore": combo_visible_shown,
        }
        if not (
            hide_all_payload["hidden"]
            and combo_frozen_a == combo_frozen_b
            and not combo_visible_hidden
            and restore_all_payload["window_shown"]
            and combo_visible_shown
            and combo_resumed > (combo_frozen_b or 0)
        ):
            raise AssertionError(f"hide_all/restore_all 组合验证失败: {evidence['combo']}")

        final_status, _ = call_tool("hfc_status-after", "hfc_status", {})
        evidence["status_after"] = {
            "task_pending": final_status["task_pending"],
            "tracked_targets": final_status["tracked_targets"],
            "ready_for_tasks": final_status["ready_for_tasks"],
        }
        if final_status["task_pending"] or final_status["tracked_targets"]:
            raise AssertionError(f"最终状态异常: {evidence['status_after']}")

        evidence["freeze_elapsed_ms"] = freeze_elapsed
        evidence["ok"] = True
        returncode, stderr = client.close()
        client = None
        evidence["server_exit"] = {"returncode": returncode, "stderr": stderr.strip()}
        if returncode != 0 or stderr.strip():
            raise AssertionError(f"MCP server 退出异常: {evidence['server_exit']}")
    except Exception as exc:
        evidence["ok"] = False
        evidence["error"] = f"{type(exc).__name__}: {exc}"
        print(json.dumps(evidence, ensure_ascii=True, indent=2))
        raise
    finally:
        if client is not None:
            try:
                code, stderr = client.close()
                evidence.setdefault("server_exit", {"returncode": code, "stderr": stderr.strip()})
            except Exception as exc:
                evidence.setdefault("server_exit", {"close_error": repr(exc)})
        if target.poll() is None:
            target.terminate()
            try:
                target.wait(timeout=5)
            except Exception:
                target.kill()
                target.wait(timeout=5)
        evidence["target_exit_code"] = target.poll()
        evidence["target_terminated"] = target.poll() is not None
        write_evidence(evidence_path, evidence)
        shutil.rmtree(workdir, ignore_errors=True)

    summary = {
        "ok": evidence.get("ok"),
        "kind": evidence["kind"],
        "evidence_path": str(evidence_path),
        "target_pid": target_pid,
        "target_terminated": evidence.get("target_terminated"),
        "initialize": evidence.get("initialize"),
        "tools": evidence.get("tools"),
        "status_before": evidence.get("status_before"),
        "freeze": evidence.get("freeze"),
        "frozen_window_rejected": evidence.get("frozen_window_rejected"),
        "unfreeze": evidence.get("unfreeze"),
        "hide_window": evidence.get("hide_window"),
        "show_window": evidence.get("show_window"),
        "combo": evidence.get("combo"),
        "status_after": evidence.get("status_after"),
        "server_exit": evidence.get("server_exit"),
        "transcript_entries": len(transcript),
    }
    print(json.dumps(summary, ensure_ascii=True, indent=2))
    return 0 if evidence.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
