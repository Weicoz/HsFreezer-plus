# HsFreezer-plus

`HsFreezer-plus` 是「雪藏 HsFreezer」的非官方增强 fork。它在不修改上游镜像文件的前提下，新增：

- **MCP 服务端**（`mcp_server/server.py`）：stdio JSON-RPC 2.0，零重型依赖，供支持 MCP 的 AI 客户端按需拉起；
- **CLI**（`snowctl.py` / `python -m mcp_server.cli`）：供终端、脚本和无 MCP 场景直接调用；
- **共用核心库**（`mcp_server/hfsfreezer.py`）：MCP 与 CLI 共用同一套保护名单、唯一名称解析、task 文件通道与审计日志。

MCP 服务端与 CLI 都是**短生命周期进程**：MCP 由客户端按需拉起子进程，CLI 每条命令一次性执行结束；不引入常驻服务、后台守护进程或新的系统配置。

## 重要边界

- 上游仓库 `superDMS/HsFreezer-Hidden-in-the-snow-` **不含雪藏主程序源码**，只有 `README.md`、`AutoUD`、`CppSuspendDemo.cpp`、`PythonSuspendDemo.py`，且**没有 LICENSE**。本 fork 不重新许可、不重新分发上游二进制；`-plus` 自有代码全部新增在独立目录/文件中（`mcp_server/`、`tests/`、`docs/`、`snowctl.py`、本文件、`AGENTS.plus.md`），不覆盖上游 `README.md` 等镜像文件。
- `main` 保持 upstream 干净镜像；开发在 `local-dev`；发布分支为 `plus`，版本后缀约定 `-plus-YYYYMMDD`（当前尚未合入 `plus`、未打 tag，待协调者红队终审后发布）。
- 实机调用依赖本机已安装 HFComponents（默认 `C:\Program Files\Common Files\HFComponents`，目录内 `pythonw.exe` 运行 `SklearnHF.pyd` 监听 `task` 文件），并且当前用户对 task 目录有写/删权限。权限不足时返回结构化错误，不绕过、不伪造修复。

## 后端与安全红线

上游 README 的「开放式调用」允许向 HFComponents 根目录写文件 `task`：

- 格式一：若干行 `<PID><标记>`，`!` 冻结、`%` 解冻、`-` 隐藏窗口、`+` 显示窗口；上游处理完成后（含出错）自动删除。
- 格式二：整份内容当 Python 代码 `exec`。

本 fork **只使用格式一**：写入同目录临时文件后以**不覆盖目标的原子重命名**（Windows `os.rename`）发布为 `task`，已有 `task` 时返回 `TASK_ALREADY_PENDING`；等待消费确认；超时仅在当前 `task` 内容仍等于本次载荷时才撤回，内容已变（被他人写入或新任务）不删除并返回诊断；**永不把用户输入拼成 Python 代码走格式二**。

硬编码安全限制：

- 保护名单：PID<=4；System/Idle/Registry/MemCompression/smss/csrss/wininit/winlogon/services/lsass/svchost/dwm/explorer/fontdrvhost/conhost/audiodg/MsMpEng/MpDefenderCoreService/nissrv/SgrmBroker/SecurityHealthService/sihost/ctfmon/taskhostw/logonui/HsFreezer/HsFreezerEx/HsFreezerMagiaMove 等系统关键或雪藏自身进程；`C:\Program Files\Common Files\HFComponents`、`C:\HsFreezer` 与 task 目录下的进程（含其 `python`/`pythonw`，路径未知时 fail-closed；路径比较会解析相对路径、符号链接/联接点、8.3 短路径与 `\\?\` 前缀）；本 MCP/CLI 进程自身及其父进程链。
- 按进程名操作必须**精确全匹配且唯一**；同名多进程返回歧义错误与候选 PID，不猜测。
- 只执行冻结/解冻/隐藏/显示与查询，不自动杀进程、删文件或写系统配置。
- 冻结窗口安全：上游对已冻结窗口调用窗口操作会阻塞 `task` 轮询；本服务会对本会话已知冻结目标拒绝 `snow_hide_window`/`snow_show_window`（`TARGET_FROZEN_WINDOW_UNSAFE`），重复 `snow_hide_all` 幂等跳过；无法确认目标是否已被别处冻结时，请先确认状态或先解冻，优先使用组合工具（`snow_hide_all` 先隐藏后冻结、`snow_restore_all` 先解冻后显示）。
- 审计日志默认 `%LOCALAPPDATA%/HsFreezer-plus/audit.log`（可用 `HFC_AUDIT_LOG` 覆盖，不得指向 task 文件），JSON Lines 记录时间、动作、目标 PID/名称、结果；`status`/`list_processes` 也记录，审计写入失败显式返回 `AUDIT_LOG_FAILED`（不静默吞）。

## 快速开始

### MCP 客户端注册示例

```json
{
  "mcpServers": {
    "hsfreezer-plus": {
      "command": "python",
      "args": ["-m", "mcp_server.server"],
      "cwd": "C:\\path\\to\\HsFreezer-plus"
    }
  }
}
```

也可以使用 `"args": ["C:\\\\path\\\\to\\\\HsFreezer-plus\\\\mcp_server\\\\server.py"]`。客户端通过 stdin/stdout 每行一条 JSON-RPC 消息通信；服务端日志只输出到 stderr。

MCP 工具（8 个）：`hfc_status`、`list_processes`、`snow_freeze`、`snow_unfreeze`、`snow_hide_window`、`snow_show_window`、`snow_hide_all`、`snow_restore_all`。

### CLI

```powershell
python snowctl.py status
python snowctl.py --json status
python snowctl.py list --query python --limit 10
python snowctl.py --json freeze 1234
python snowctl.py --json unfreeze 1234
python snowctl.py --json hide-window "Notepad.exe"
python snowctl.py --json show-window "Notepad.exe"
python snowctl.py --json hide-all 1234
python snowctl.py --json restore-all 1234
```

`snowctl.py` 与 `python -m mcp_server.cli` 等价。目标参数：ASCII 纯数字按 PID 解析（非 ASCII 数字字符返回参数错误）；否则按进程名精确全匹配且唯一。`--json` 机器可读输出（成功与错误都写 stdout），退出码区分错误类别：`0` 成功、`1` 内部错误、`2` 参数错误、`3` 目标解析/冻结窗口状态错误、`4` 受保护进程、`5` task 通道错误、`6` 审计日志错误。

## 验证摘要

真实命令与结果（详见 `docs/project.md` 与 `docs/guide.md`）：

- `python -m unittest discover -s tests -v`：56 项单测全部通过（保护名单与路径规范化、名称歧义、task 格式一不覆盖原子写/并发/超时内容校验、冻结窗口拒绝与 hide_all 幂等、审计冲突与失败显式报错、窗口辅助过滤、组合工具状态、MCP 协议、stdio 伪通道 E2E、CLI）。
- `python tests/canary_real.py`：MCP stdio 实机金丝雀通过（证据 `%TEMP%\hsfreezer-plus-mcp-canary-20261220-200455.json`）；真实 `154008!` 后心跳停止，冻结态调用 `snow_hide_window` 返回 `TARGET_FROZEN_WINDOW_UNSAFE` 且未阻塞通道，`154008%` 后恢复；`-`/`+` 仅枚举到真实 Tk 窗口（`windows_found=1`），独立 Win32 可见性与 `list_processes.window_visible` 一致；`snow_hide_all`/`snow_restore_all` 通过；server 退出码 0、stderr 为空；目标进程已终止。
- `python tests/canary_cli_real.py`：CLI 实机金丝雀通过（证据 `%TEMP%\hsfreezer-plus-cli-canary-20261220-200915.json`）；自建 PID `160524` 的 `freeze`/`unfreeze` 心跳停止/恢复、`hide-window`/`show-window` 生效、`freeze 4` 返回退出码 4 与 `PROTECTED_PROCESS`，审计日志记录了目标 PID 的动作。

## 文档

- [docs/project.md](docs/project.md)：目标、决策、现状、待办与验证记录。
- [docs/guide.md](docs/guide.md)：MCP/CLI 启动、工具说明、协议、安全边界、排障。
- [AGENTS.plus.md](AGENTS.plus.md)：本仓自有开发规则。
