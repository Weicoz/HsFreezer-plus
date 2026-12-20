# HsFreezer-plus 使用指南

## 前置条件

- Windows，Python 3（本项目只需标准库，无第三方依赖）。
- 本机已安装 HFComponents，默认目录 `C:\Program Files\Common Files\HFComponents`，包含 `pythonw.exe`、`SklearnHF.pyd` 等，且 `pythonw.exe` 正在运行（监听 `task` 文件）。
- 当前用户对 task 目录有写入与删除权限（普通用户只读，通常需要以管理员/提权运行调用方，或由管理员授予目录写权限；本项目不自动修改 ACL）。
- 雪藏主程序不在本仓库源码中；`hfc_status` 仅基于 HFComponents 组件、运行进程与常见安装路径探测。

## MCP 服务端

### 启动

```powershell
cd C:\path\to\HsFreezer-plus
python -m mcp_server.server
# 或
python mcp_server\server.py
```

stdin/stdout 每行一条 JSON-RPC 2.0 消息（UTF-8，LF 结尾），日志只写 stderr，不污染 stdout。启动后等待客户端发送 `initialize`。

### MCP 客户端注册示例

```json
{
  "mcpServers": {
    "hsfreezer-plus": {
      "command": "python",
      "args": ["-m", "mcp_server.server"],
      "cwd": "C:\\path\\to\\HsFreezer-plus",
      "env": {
        "HFC_TASK_DIR": "C:\\Program Files\\Common Files\\HFComponents"
      }
    }
  }
}
```

`env` 均可省略：`HFC_TASK_DIR` 默认 `C:\Program Files\Common Files\HFComponents`；`HFC_AUDIT_LOG` 默认 `%LOCALAPPDATA%\HsFreezer-plus\audit.log`；`HFC_TASK_TIMEOUT_SEC` 默认 `10`。

### 协议要点

- 支持 `initialize`（`protocolVersion` 协商，支持 `2025-06-18`、`2025-03-26`、`2024-11-05`；客户端版本不在列表时回退到最新 `2025-06-18`；缺失默认最新）、`notifications/initialized`（无响应）、`ping`、`tools/list`、`tools/call`。
- JSON-RPC 协议错误：`-32700` 解析错误、`-32600` 非法请求、`-32601` 方法不存在、`-32602` 参数错误（未知工具、参数类型/未知字段/pid 与 name 同时或都未提供等）。
- 工具领域错误：正常 JSON-RPC 响应中 `result.isError = true`，`content[0].text` 是 JSON `{"ok": false, "error": {"code", "message", "details"}}`。
- 工具成功：`result.isError = false`，`content[0].text` 是 JSON `{"ok": true, ...}`。
- 通知（没有 `id`）不返回响应。

### MCP 工具说明

| 工具 | 参数 | 行为 |
| --- | --- | --- |
| `hfc_status` | 无 | 检查 task 目录、写权限、HFComponents/雪藏安装、`pythonw` 监听、后端说明（仅格式一）、本次会话已跟踪冻结目标。不提交 task、无进程变更；仅做临时写权限探针并追加审计记录。 |
| `list_processes` | `query?` 字符串、`limit?` 1-200（默认 50） | 只读列出候选进程：`pid`、`name`、`exe`、`has_window`、`window_visible`、`window_title`、`memory_mb`、`parent_pid`。按名称子串（大小写不敏感）过滤；排除受保护/系统/雪藏相关进程；窗口枚举忽略 IME/Tk 隐藏辅助窗口（`MSCTFIME UI`、`Default IME`、`TtkMonitorWindow`）；按可见窗口优先、内存降序排序。 |
| `snow_freeze` | `pid` 或 `name` 二选一 | 写 `<PID>!` 冻结进程，等待 task 被消费。 |
| `snow_unfreeze` | `pid` 或 `name` 二选一 | 写 `<PID>%` 解冻进程。 |
| `snow_hide_window` | `pid` 或 `name` 二选一 | 写 `<PID>-` 隐藏顶层窗口；无顶层窗口返回 `NO_WINDOW`。禁止对已冻结进程直接调用：本会话已知冻结目标返回 `TARGET_FROZEN_WINDOW_UNSAFE`；若目标可能被本会话之外冻结，先确认状态或先解冻。 |
| `snow_show_window` | `pid` 或 `name` 二选一 | 写 `<PID>+` 显示顶层窗口；无顶层窗口返回 `NO_WINDOW`。禁止对已冻结进程直接调用：本会话已知冻结目标返回 `TARGET_FROZEN_WINDOW_UNSAFE`，请改用 `snow_restore_all`。 |
| `snow_hide_all` | `pid` 或 `name` 二选一 | 组合：先隐藏窗口 `-`，确认后再冻结 `!`。无窗口时冻结仍生效并标记隐藏跳过（`NO_WINDOW`）。目标已在本会话冻结时幂等跳过（`idempotent_skip=true`，`ALREADY_FROZEN`，不再下发 `-`/`!`）。 |
| `snow_restore_all` | `pid` 或 `name` 二选一 | 组合：先解冻 `%`，确认后再显示窗口 `+`。无窗口时解冻仍生效并标记显示跳过（`NO_WINDOW`）。 |

### 目标解析规则

- `pid`：必须是真实存在（或刚解析到）的进程；PID<=4 直接拒绝；受保护进程拒绝。
- `name`：精确全匹配（大小写不敏感，可省略 `.exe`），且**全系统唯一**。同名多进程返回 `AMBIGUOUS_PROCESS_NAME` 与候选 `pid` 列表，不猜测；找不到返回 `PROCESS_NOT_FOUND`。
- 典型错误码：`INVALID_ARGUMENTS`、`PROCESS_NOT_FOUND`、`AMBIGUOUS_PROCESS_NAME`、`PROTECTED_PROCESS`、`NO_WINDOW`、`TARGET_FROZEN_WINDOW_UNSAFE`、`TASK_DIR_NOT_FOUND`、`TASK_ALREADY_PENDING`、`TASK_WRITE_DENIED`、`TASK_WRITE_FAILED`、`TASK_NOT_CONSUMED`、`AUDIT_LOG_FAILED`、`PROCESS_SNAPSHOT_FAILED`。

## CLI

### 用法

`snowctl.py` 与 `python -m mcp_server.cli` 等价，每次执行都是短生命周期进程：

```powershell
python snowctl.py status
python snowctl.py --json status
python snowctl.py list --query steam --limit 20
python snowctl.py list --json --query steam
python snowctl.py freeze 1234
python snowctl.py --json freeze 1234
python snowctl.py unfreeze "Notepad.exe"
python snowctl.py hide-window 1234
python snowctl.py show-window 1234
python snowctl.py --json hide-all 1234
python snowctl.py --json restore-all "Notepad.exe"
```

`--json` / `-j` 可放在子命令前或子命令后。成功与错误都向 stdout 输出 JSON；人类可读模式成功向 stdout 输出摘要、错误向 stderr 输出 `错误 [CODE]: message` 与 details。

目标参数规则：ASCII 纯数字按 PID 解析（非 ASCII 数字字符返回 `INVALID_ARGUMENTS`，退出码 2）；否则按进程名（同 MCP 的精确全匹配且唯一规则）。`list --limit` 超出 1-200 或非整数返回参数错误退出码 2。

### 退出码

| 退出码 | 含义 | 典型错误码 |
| --- | --- | --- |
| `0` | 成功 | — |
| `1` | 内部错误 | `INTERNAL_ERROR` |
| `2` | 参数/用法错误 | `INVALID_ARGUMENTS`、`INVALID_PID`、argparse 解析失败 |
| `3` | 目标解析/冻结窗口状态错误 | `PROCESS_NOT_FOUND`、`AMBIGUOUS_PROCESS_NAME`、`NO_WINDOW`、`TARGET_FROZEN_WINDOW_UNSAFE` |
| `4` | 受保护进程 | `PROTECTED_PROCESS` |
| `5` | task 通道错误 | `TASK_DIR_NOT_FOUND`、`TASK_ALREADY_PENDING`、`TASK_WRITE_DENIED`、`TASK_WRITE_FAILED`、`TASK_NOT_CONSUMED`、`PROCESS_SNAPSHOT_FAILED`、`UNSUPPORTED_PLATFORM` |
| `6` | 审计日志错误 | `AUDIT_LOG_FAILED` |

### MCP 与 CLI 的分工

| 场景 | 推荐入口 | 生命周期 |
| --- | --- | --- |
| 支持 MCP 的 AI 客户端 | MCP stdio（客户端按需拉起 `python -m mcp_server.server`） | 客户端会话期间子进程存活，客户端退出即结束 |
| 终端、脚本、定时任务、无 MCP 的 AI 工具 | CLI（`snowctl.py` / `python -m mcp_server.cli`） | 每条命令一个短生命周期进程 |

两者共用 `mcp_server/hfsfreezer.py` 的同一套保护名单、名称解析、task 通道、审计与错误语义；没有常驻服务或后台守护进程。注意：CLI 每次调用是新进程，`status.tracked_targets` 只反映当前进程内跟踪目标（通常为空）；MCP 在会话内保留冻结跟踪。

## 安全边界

- **保护名单（硬编码并有单测）**：PID<=4；`System`、`Idle`、`System Idle Process`、`Registry`、`MemCompression`/`Memory Compression`、`smss`、`csrss`、`wininit`、`winlogon`、`services`、`lsass`、`svchost`、`dwm`、`explorer`、`fontdrvhost`、`conhost`、`audiodg`、`MsMpEng`、`MpDefenderCoreService`、`nissrv`、`SgrmBroker`、`SecurityHealthService`、`sihost`、`ctfmon`、`taskhostw`、`logonui`、`HsFreezer`/`HsFreezerEx`/`HsFreezerMagiaMove`、名称含 `hsfreezer`/`雪藏` 的进程；HFComponents 组件目录（默认 `C:\Program Files\Common Files\HFComponents`）、`C:\HsFreezer` 与 task 目录下任何进程（含其 `python`/`pythonw`；`python`/`pythonw` 路径未知时 fail-closed）；调用进程自身及父进程链。路径比较会解析相对路径、符号链接/联接点、8.3 短路径，并去除 `\\?\` 前缀后比较。
- **只写格式一**：`task` 内容只可能是 `<PID>!`、`<PID>%`、`<PID>-`、`<PID>+` 之一加换行；不写 Python 代码、不走格式二。用户输入（包括恶意名称字符串）只用于进程名匹配，不能进入 `task` 载荷。
- **不覆盖原子写与消费确认**：同目录临时文件 `.plus-task-*.tmp` → `fsync` → Windows `os.rename` 到 `task`（目标存在时原子抛 `FileExistsError`，映射为 `TASK_ALREADY_PENDING`，不会静默覆盖）。写入后轮询确认 task 被消费删除；超时仅在当前 `task` 内容与本次载荷一致时撤回，内容已变则不删除并返回 `TASK_NOT_CONSUMED`（`details` 含 `task_existed_at_timeout`、`task_content_matched`、`withdrawn`、`withdraw_skipped_reason`、`hint` 等）。
- **审计日志**：默认 `%LOCALAPPDATA%\HsFreezer-plus\audit.log`，JSON Lines，每条包含时间（UTC ISO8601）、动作、目标 PID/名称、结果、错误码与消息；`HFC_AUDIT_LOG` 可覆盖，但解析后不得指向 `task_dir\task`（冲突返回 `AUDIT_LOG_FAILED`，不写 task）。`status`/`list_processes` 也记录；任何审计写入失败（含查询与 `NO_WINDOW` 跳过路径）显式返回 `AUDIT_LOG_FAILED`，不静默吞。
- **动作范围**：仅冻结/解冻/隐藏/显示与查询，不杀进程、不删文件、不写系统配置/注册表/计划任务。

## 排障

- **`TASK_DIR_NOT_FOUND` / `TASK_WRITE_DENIED` / `hfc_status.writable=false`**：确认 HFComponents 已安装在该路径、当前用户对目录有写权限（Program Files 通常需要提权调用方或管理员授权）；错误 `details.os_error` 保留系统报错，不伪装修复。可用 `HFC_TASK_DIR` 指向测试用可写目录做离线验证。
- **`TASK_NOT_CONSUMED`**：检查 `C:\Program Files\Common Files\HFComponents\pythonw.exe`（`SklearnHF.pyd`）是否运行、task 文件是否被其他程序占用、杀软是否拦截；`details` 中的 `task_existed_at_timeout`/`withdrawn`/`hint` 可定位。若上游 watcher 在处理某个动作时阻塞，超时后本服务会尽力撤回 `task`，避免陈旧任务在之后被误执行。
- **对已冻结进程隐藏/显示窗口**：实机观察上游对已冻结窗口执行 `-` 可能阻塞 `task` 轮询（10 秒未消费），目标恢复/终止后 watcher 恢复。本服务对已知冻结目标（本会话 `snow_freeze`/`snow_hide_all` 后未解冻）调用 `snow_hide_window`/`snow_show_window` 会拒绝下发并返回 `TARGET_FROZEN_WINDOW_UNSAFE`；重复 `snow_hide_all` 幂等跳过（`ALREADY_FROZEN`）。请先解冻或使用 `snow_hide_all`（先隐藏后冻结）与 `snow_restore_all`（先解冻后显示）。无法确认目标是否已被别处冻结时，不要直接对已冻结进程隐藏/显示，先确认状态或先解冻，再使用组合工具。
- **`NO_WINDOW`**：目标没有可见或带标题的顶层窗口（例如纯控制台后台进程）；组合工具会在结果中标记跳过窗口步骤但保留冻结/解冻。
- **`AMBIGUOUS_PROCESS_NAME`**：存在多个同名进程；使用 `details.candidates` 中的 `pid` 指定目标。
- **`PROTECTED_PROCESS`**：目标命中保护名单、PID<=4、HFComponents 目录进程或调用进程父链；这是预期拒绝，不提供绕过。
- **`AUDIT_LOG_FAILED`**：审计日志路径不可写（例如被设为目录）或与 `task_dir\task` 冲突（`details.reason=audit_log_conflicts_task_file`）；检查 `HFC_AUDIT_LOG` 与父目录权限。CLI 对应退出码 6。
- **中文乱码**：Windows 管道/重定向下可设置 `PYTHONIOENCODING=utf-8`；`--json` 输出为纯 ASCII 转义，适合机器解析。

## 测试与验证

```powershell
# 定向单测（离线伪 task 通道，不挂起真实进程）
python -m unittest discover -s tests -v

# 实机 MCP stdio 金丝雀（真实 task 通道；只操作自建无害测试进程）
python tests/canary_real.py

# 实机 CLI 金丝雀（真实 task 通道；只操作自建无害测试进程）
python tests/canary_cli_real.py
```

实机金丝雀会自建带心跳与 tkinter 窗口的 Python 测试进程，只向它的 PID 下发冻结/解冻/隐藏/显示并在结束时终止它；严禁把其中的 PID 替换为正在运行的游戏/模拟器/浏览器/用户进程。实机写入 `task` 通常需要提权，且必须确认 HFComponents watcher 正在运行。

## 文档链接

- [README.plus.md](../README.plus.md)
- [docs/project.md](project.md)
- [AGENTS.plus.md](../AGENTS.plus.md)
