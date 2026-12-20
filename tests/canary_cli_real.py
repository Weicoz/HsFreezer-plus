#!/usr/bin/env python3
"""CLI 实机金丝雀（只针对本脚本自建的无害测试进程）。

用法：
    python tests/canary_cli_real.py [--evidence-out PATH]

通过 `python snowctl.py ...` 短生命周期进程执行 status/list/freeze/unfreeze，
并额外验证保护进程拒绝退出码，所有变更操作强制断言只针对自建子进程 PID。
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.canary_support import (  # noqa: E402
    create_target_workspace,
    read_heartbeat,
    start_target,
    wait_heartbeat,
    wait_heartbeat_advance,
    wait_win32_visible,
    win32_pid_has_visible_window,
    write_evidence,
)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="HsFreezer-plus CLI real canary")
    parser.add_argument("--evidence-out", default=None)
    args = parser.parse_args(argv)

    stamp = time.strftime("%Y%m%d-%H%M%S")
    evidence_path = (
        Path(args.evidence_out)
        if args.evidence_out
        else Path(tempfile.gettempdir()) / f"hsfreezer-plus-cli-canary-{stamp}.json"
    )
    workdir, target_script, heartbeat = create_target_workspace()
    target = start_target(target_script, heartbeat, with_window=True)
    target_pid = target.pid
    commands: list[dict[str, Any]] = []
    evidence: dict[str, Any] = {
        "kind": "cli-real-canary",
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "target_pid": target_pid,
        "task_dir_env_override": os.environ.get("HFC_TASK_DIR"),
        "commands": commands,
    }
    try:
        def run_cli(cli_args: list[str], *, timeout: float = 30.0) -> tuple[int, Optional[dict[str, Any]], str, str]:
            env = dict(os.environ)
            env["PYTHONIOENCODING"] = "utf-8"
            command = [sys.executable, "snowctl.py"] + cli_args
            completed = subprocess.run(
                command,
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
            payload = None
            try:
                payload = json.loads(completed.stdout) if completed.stdout.strip() else None
            except json.JSONDecodeError:
                payload = None
            commands.append(
                {
                    "argv": ["python", "snowctl.py"] + cli_args,
                    "returncode": completed.returncode,
                    "stdout_json": payload,
                    "stdout_raw": None if payload is not None else completed.stdout,
                    "stderr": completed.stderr,
                }
            )
            return completed.returncode, payload, completed.stdout, completed.stderr

        def assert_target_payload(cli_args: list[str], payload: dict[str, Any]) -> None:
            # 所有变更命令必须以目标 pid 作为参数，作为 canary 安全护栏
            if str(target_pid) not in cli_args:
                raise AssertionError(f"canary 安全护栏拒绝非自建目标: {cli_args}")
            if not payload or not payload.get("ok"):
                raise AssertionError(f"CLI 调用失败: {cli_args} -> {payload}")

        code, status, _, _ = run_cli(["status", "--json"])
        if code != 0 or not status or not status.get("ok"):
            raise AssertionError(f"CLI status 失败: {status}")
        evidence["status"] = {
            key: status[key]
            for key in (
                "task_dir",
                "dir_exists",
                "writable",
                "hfcomponents_installed",
                "watcher_running",
                "ready_for_tasks",
                "audit_log",
            )
        }
        if not status["ready_for_tasks"]:
            raise AssertionError(f"HFComponents task 通道未就绪: {evidence['status']}")

        ticker_before = wait_heartbeat(heartbeat, minimum=3, timeout=8.0)
        deadline = time.time() + 5.0
        while time.time() < deadline and not win32_pid_has_visible_window(target_pid):
            time.sleep(0.05)
        visible_before = win32_pid_has_visible_window(target_pid)
        code, listing, _, _ = run_cli(["list", "--query", "python", "--limit", "200", "--json"])
        if code != 0 or not listing or not listing.get("ok"):
            raise AssertionError(f"CLI list 失败: {listing}")
        target_view = next((p for p in listing["processes"] if p["pid"] == target_pid), None)
        if target_view is None:
            raise AssertionError(f"CLI list 未包含目标 PID {target_pid}")
        evidence["list_target"] = target_view
        evidence["win32_visible_before"] = visible_before
        if not visible_before or not target_view["window_visible"]:
            raise AssertionError(f"测试进程窗口未就绪: {target_view}")

        freeze_args = ["freeze", str(target_pid), "--json"]
        code, freeze_payload, _, _ = run_cli(freeze_args)
        if code != 0:
            raise AssertionError(f"CLI freeze 失败: {freeze_payload}")
        assert_target_payload(freeze_args, freeze_payload)  # type: ignore[arg-type]
        time.sleep(0.4)
        frozen_a, line_a = read_heartbeat(heartbeat)
        time.sleep(1.3)
        frozen_b, line_b = read_heartbeat(heartbeat)
        evidence["freeze"] = {
            "task": freeze_payload["freeze"]["task"],  # type: ignore[index]
            "heartbeat_during": {"first": frozen_a, "second": frozen_b, "stalled": frozen_a == frozen_b},
        }
        if frozen_a is None or frozen_a != frozen_b:
            raise AssertionError(f"CLI 冻结期间心跳未停止: {evidence['freeze']}")

        unfreeze_args = ["unfreeze", str(target_pid), "--json"]
        code, unfreeze_payload, _, _ = run_cli(unfreeze_args)
        if code != 0:
            raise AssertionError(f"CLI unfreeze 失败: {unfreeze_payload}")
        assert_target_payload(unfreeze_args, unfreeze_payload)  # type: ignore[arg-type]
        resumed_ticker = wait_heartbeat_advance(heartbeat, frozen_b, timeout=6.0)
        evidence["unfreeze"] = {
            "task": unfreeze_payload["unfreeze"]["task"],  # type: ignore[index]
            "heartbeat_resumed": {"from": frozen_b, "to": resumed_ticker, "resumed": True},
        }
        evidence["heartbeat_lines"] = {"stalled": line_a == line_b, "last_before_unfreeze": line_b}

        # CLI 窗口隐藏/显示（可选补充实机证据）
        hide_args = ["hide-window", str(target_pid), "--json"]
        code, hide_payload, _, _ = run_cli(hide_args)
        if code != 0:
            raise AssertionError(f"CLI hide-window 失败: {hide_payload}")
        assert_target_payload(hide_args, hide_payload)  # type: ignore[arg-type]
        hidden_ok = wait_win32_visible(target_pid, False, timeout=4.0)
        win32_actual_after_hide = win32_pid_has_visible_window(target_pid)
        show_args = ["show-window", str(target_pid), "--json"]
        code, show_payload, _, _ = run_cli(show_args)
        if code != 0:
            raise AssertionError(f"CLI show-window 失败: {show_payload}")
        assert_target_payload(show_args, show_payload)  # type: ignore[arg-type]
        shown_ok = wait_win32_visible(target_pid, True, timeout=4.0)
        win32_actual_after_show = win32_pid_has_visible_window(target_pid)
        evidence["window"] = {
            "hide_task": hide_payload["hide_window"]["task"],  # type: ignore[index]
            "hidden_ok": hidden_ok,
            "win32_visible_actual_after_hide": win32_actual_after_hide,
            "show_task": show_payload["show_window"]["task"],  # type: ignore[index]
            "shown_ok": shown_ok,
            "win32_visible_actual_after_show": win32_actual_after_show,
        }
        if not hidden_ok or win32_actual_after_hide or not shown_ok or not win32_actual_after_show:
            raise AssertionError(f"CLI 窗口隐藏/显示验证失败: {evidence['window']}")

        # 保护进程拒绝：CLI 退出码应为 4，且不写 task
        code, protected_payload, _, _ = run_cli(["freeze", "4", "--json"])
        evidence["protected_rejection"] = {
            "returncode": code,
            "payload": protected_payload,
        }
        if code != 4 or not protected_payload or protected_payload.get("error", {}).get("code") != "PROTECTED_PROCESS":
            raise AssertionError(f"CLI 保护进程拒绝不符合预期: {evidence['protected_rejection']}")

        code, final_status, _, _ = run_cli(["status", "--json"])
        if code != 0 or not final_status or not final_status.get("ok"):
            raise AssertionError(f"CLI 最终 status 失败: {final_status}")
        evidence["status_after"] = {
            "task_pending": final_status["task_pending"],
            "tracked_targets": final_status["tracked_targets"],
        }
        if final_status["task_pending"]:
            raise AssertionError("CLI canary 结束后仍有 task 文件待处理")

        audit_path = Path(final_status["audit_log"])
        audit_records: list[dict[str, Any]] = []
        if audit_path.exists():
            for line in audit_path.read_text(encoding="utf-8").splitlines()[-200:]:
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if record.get("target_pid") == target_pid:
                    audit_records.append(record)
        evidence["audit_records_for_target"] = audit_records[-12:]
        evidence["ok"] = True
    except Exception as exc:
        evidence["ok"] = False
        evidence["error"] = f"{type(exc).__name__}: {exc}"
        print(json.dumps(evidence, ensure_ascii=True, indent=2))
        raise
    finally:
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
        "status": evidence.get("status"),
        "list_target": evidence.get("list_target"),
        "freeze": evidence.get("freeze"),
        "unfreeze": evidence.get("unfreeze"),
        "window": evidence.get("window"),
        "protected_rejection": evidence.get("protected_rejection"),
        "status_after": evidence.get("status_after"),
        "audit_records_for_target": evidence.get("audit_records_for_target"),
    }
    print(json.dumps(summary, ensure_ascii=True, indent=2))
    return 0 if evidence.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
