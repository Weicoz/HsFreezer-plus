# HsFreezer-plus 项目导航

## 目标

让主人的 AI 或终端脚本通过统一的安全接口调用「雪藏 HsFreezer」，对指定软件/游戏执行冻结、解冻、隐藏窗口、显示窗口并列出候选进程。交付形态：

- MCP stdio 服务端，供支持 MCP 的 AI 客户端按需拉起子进程；
- CLI，供终端/脚本/无 MCP 场景直接调用；
- 两者共用同一核心库、同一保护名单、同一 task 通道与审计日志，均为短生命周期进程，无常驻服务或后台守护。

## 上游事实（已核实）

- 仓库：`Weicoz/HsFreezer-plus`（fork）；`upstream` = `https://github.com/superDMS/HsFreezer-Hidden-in-the-snow-.git`。
- 上游 `main` 仅含 `README.md`、`AutoUD`、`CppSuspendDemo.cpp`、`PythonSuspendDemo.py`，**不含雪藏主程序源码，无 LICENSE**。不得重新许可或再分发上游二进制；`main` 保持 upstream 干净镜像。
- 上游 README「开放式调用」：向 HFComponents 根目录写 `task` 文件，格式一为每行 `<PID><标记>`（`!` 冻结 / `%` 解冻 / `-` 隐藏窗口 / `+` 显示窗口），格式二为整份内容当 Python 代码 `exec`；上游处理完成后（含出错）自动删除 `task`。
- 本机已安装 HFComponents 于 `C:\Program Files\Common Files\HFComponents`，`pythonw.exe`（`SklearnHF.pyd`）监听运行，目录内存在 `pythonw.exe`、`python.exe`、`SklearnHF.pyd`；雪藏主程序位于 `C:\HsFreezer\雪藏Hsfreezer.exe`。
- 实机探测确认：上游 `pythonw` 约数百毫秒内消费并删除 `task`；`!` 后目标进程心跳停止、`%` 后恢复。
- 实机发现：对**已冻结**进程再下发 `-`（隐藏窗口）时，上游 `task` 文件 10 秒内未被消费（疑似上游对冻结窗口调用 ShowWindow 阻塞轮询）；目标终止/恢复后 watcher 恢复响应。因此组合工具采用「先隐藏再冻结」的顺序。

## 关键决策

1. **MCP 保持 stdio 薄壳 + 新增 CLI**：MCP 由客户端按需拉起子进程；CLI 每条命令短生命周期运行；两者共用 `mcp_server/hfsfreezer.py`，不引入常驻服务/守护进程，不复制或放宽安全规则。
2. **task 通道只走格式一、不覆盖原子写与内容校验撤回**：`format_task_line` 仅允许 `[1-9][0-9]*[!%+-]\n`；先在同目录写 `.plus-task-*.tmp`、`fsync` 后用 Windows `os.rename` 发布为 `task`（目标存在时原子抛 `FileExistsError` → `TASK_ALREADY_PENDING`，不静默覆盖，临时文件必清理）；轮询等待消费。超时仅在当前 `task` 内容等于本次载荷时才撤回，内容已变（他人写入/新任务）不删除并返回 `TASK_NOT_CONSUMED` 诊断（含 `task_existed_at_timeout`、`task_content_matched`、`withdrawn`、`withdraw_skipped_reason`、`hint` 等）。进程内锁只覆盖写入与撤回临界区，不覆盖轮询。格式二在实现层面完全禁用。
3. **硬编码安全红线与路径规范化**：PID<=4；系统关键/雪藏自身保护名单（含 MpDefenderCoreService、nissrv、SgrmBroker、sihost、ctfmon、taskhostw、logonui）；HFComponents（默认目录及 task 目录）、`C:\HsFreezer` 下进程保护（`python`/`pythonw` 路径未知时 fail-closed）；路径规范化使用 `expanduser` + `abspath` + `realpath`（解析相对路径、符号链接/联接点、8.3 短路径）并去除 `\\?\` 前缀后 `normcase` 比较；当前 MCP/CLI 进程自身及父进程链保护。名称解析全匹配且全系统唯一，同名多进程返回歧义与候选 PID，不猜测。所有失败返回结构化错误并写审计日志。
4. **组合工具顺序与冻结窗口防护**：`snow_hide_all` / `hide-all` = 先隐藏窗口 `-`，确认后再冻结 `!`；`snow_restore_all` / `restore-all` = 先解冻 `%`，再显示窗口 `+`；两者复用同一底层 `_do_freeze` / `_do_unfreeze` / `_do_window_action`。对 `self._tracked` 中已知冻结目标直接调用 `hide_window`/`show_window` 时拒绝下发并返回 `TARGET_FROZEN_WINDOW_UNSAFE`；对已冻结目标重复 `snow_hide_all` 幂等跳过（`idempotent_skip=true`、`ALREADY_FROZEN`，不下发 `-`/`!`）。`hide_all` 成功后 tracked 记录正确写入 `hidden_by_mcp=true` 与 `window_visible=false`；无法确认是否被外部冻结时在工具描述/指南警示先确认或先解冻。
5. **窗口语义与辅助窗口过滤**：枚举顶层窗口时忽略 IME/Tk 隐藏辅助窗口（`MSCTFIME UI`、`Default IME`、`TtkMonitorWindow` 等类名/标题）；`has_window` 表示存在相关顶层窗口（可见或带标题的隐藏窗口），`window_visible` 表示其中存在可见窗口；`list_processes` 按 `window_visible`、`has_window`、内存降序排序。
6. **CLI 退出码**：`0` 成功、`1` 内部错误、`2` 参数错误（含非 ASCII 数字目标 `INVALID_ARGUMENTS`）、`3` 目标解析/冻结窗口状态错误（`PROCESS_NOT_FOUND`/`AMBIGUOUS_PROCESS_NAME`/`NO_WINDOW`/`TARGET_FROZEN_WINDOW_UNSAFE`）、`4` 受保护进程（`PROTECTED_PROCESS`）、`5` task 通道错误（`TASK_*`/`PROCESS_SNAPSHOT_FAILED`/`UNSUPPORTED_PLATFORM`）、`6` 审计日志错误（`AUDIT_LOG_FAILED`）。`--json` 时成功与错误均写 stdout 的 `{"ok": ...}` JSON。目标参数仅 ASCII 纯数字按 PID 解析。
7. **审计日志与冲突防护**：默认 `%LOCALAPPDATA%/HsFreezer-plus/audit.log`，可用 `HFC_AUDIT_LOG` 覆盖，但解析后不得指向 `task_dir\task`（冲突返回 `AUDIT_LOG_FAILED`，不写 task）；JSON Lines 包含 `time`、`action`、`target_pid`、`target_name`、`result`、`code`、`message` 及动作附加字段。查询（status/list）也记录；任何审计写入失败（含查询、`NO_WINDOW` 跳过路径与错误路径）显式返回 `AUDIT_LOG_FAILED`，不静默吞。
8. **环境覆盖**：`HFC_TASK_DIR` 覆盖 task 目录（离线单测用），`HFC_TASK_TIMEOUT_SEC` 覆盖消费超时（默认 10 秒），`HFC_AUDIT_LOG` 覆盖审计日志路径（禁止与 task 文件冲突）。
9. **Git 与版本规范**：`main` 保持 upstream 干净镜像；`local-dev` 承载全部改动（中文提交）；完成后推送 `origin local-dev` 非强推；暂不合入 `plus`、不打 tag，待红队终审后按发布分支 `plus`、版本后缀 `-plus-YYYYMMDD` 发版。

## 现状

- 已交付：`mcp_server/hfsfreezer.py`（核心库）、`mcp_server/server.py`（MCP 协议层与 8 工具）、`mcp_server/cli.py` + `snowctl.py`（CLI）、`tests/`（56 项单测 + 两份实机金丝雀脚本）、`README.plus.md`、`docs/project.md`、`docs/guide.md`、`AGENTS.plus.md`、`.gitignore`。
- MCP 工具：`hfc_status`、`list_processes`、`snow_freeze`、`snow_unfreeze`、`snow_hide_window`、`snow_show_window`、`snow_hide_all`、`snow_restore_all`。
- CLI 子命令：`status`、`list`、`freeze`、`unfreeze`、`hide-window`、`show-window`、`hide-all`、`restore-all`，与 MCP 工具一一对应。
- 分支：`local-dev`；已按规范提交并推送 `origin local-dev`。
- 状态：MVP 完成；已完成红队终审 `96f864d` 的 P1-1..P1-5 与 P2-1..P2-6 全部修复、回归单测与实机复测，并提交推送 `origin local-dev`；等待协调者复审后决定是否合入 `plus` 发布。

## 红队终审修复记录（针对 `96f864d`）

- **P1-1**：`submit_task` 改用不覆盖目标的 `os.rename`（`FileExistsError` → `TASK_ALREADY_PENDING`，临时文件清理）；进程内锁收敛到写入/撤回临界区；超时撤回前读取当前 task 与本次 payload 比对，仅一致才删除，否则返回 `task_content_matched=false`、`withdraw_skipped_reason=task_content_changed` 且不删除。
- **P1-2**：`_norm_path` 使用 `expanduser`/`abspath`/`realpath` 解析相对路径、符号链接/联接点与 8.3 短路径并去除 `\\?\` 前缀；单测覆盖相对 `HFC_TASK_DIR`、8.3 短路径、符号链接与 `\\?\` 前缀下保护与 watcher 识别。
- **P1-3**：`_do_freeze` 支持 `hidden_by_mcp`/`window_visible` 覆盖；`hide_all` 成功后 tracked 正确记录 `hidden_by_mcp=true` 与 `window_visible=false`，`restore_all` 后清除；单测断言 tracked 状态。
- **P1-4**：`_do_window_action` 对 tracked 冻结目标拒绝 `-`/`+` 并返回 `TARGET_FROZEN_WINDOW_UNSAFE`；重复 `hide_all` 幂等跳过；`restore_all` 保持先解冻后显示；MCP 工具描述、`INSTRUCTIONS`、指南与 README 均加入冻结窗口警示；实机金丝雀验证冻结后 `snow_hide_window` 被拒且通道未阻塞。
- **P1-5**：移除 `_audit_safe` 静默路径；`list_processes`、`status` 与 `NO_WINDOW` 跳过路径审计失败均显式返回 `AUDIT_LOG_FAILED`（CLI 退出码 6），错误路径审计失败也升级为 `AUDIT_LOG_FAILED` 并保留 `original_error`。
- **P2-1**：CLI `hide-all` 帮助改为「组合：先隐藏窗口再冻结（复用同一底层实现）」。
- **P2-2**：`_audit` 写入前比对解析后的审计路径与 `task_dir\task`，冲突返回 `AUDIT_LOG_FAILED`（`reason=audit_log_conflicts_task_file`）并拒绝写入。
- **P2-3**：`DEFAULT_FREEZER_DIR` 加入保护目录；`PROTECTED_NAMES` 补齐 MpDefenderCoreService、nissrv、SgrmBroker、sihost、ctfmon、taskhostw、logonui。
- **P2-4**：CLI `_parse_target` 仅接受 ASCII 纯数字为 PID；非 ASCII 数字字符返回 `INVALID_ARGUMENTS`（退出码 2）。
- **P2-5**：MCP 非法类型 `id`（bool/dict/list）直接返回 `-32600 Invalid Request`，不再降级为 null；顶层 `oneOf` 保持不变。
- **P2-6**：`hfc_status` 描述澄清「不提交 task、无进程变更，仅临时写权限探针与审计记录」；窗口枚举过滤 `MSCTFIME UI`、`Default IME`、`TtkMonitorWindow` 等辅助窗口，实机 `windows_found` 从 4 降为 1。

## 验证记录

| 检查 | 命令 | 结果 |
| --- | --- | --- |
| 定向单测（56 项） | `python -m unittest discover -s tests -v` | 通过：`Ran 56 tests ... OK` |
| MCP stdio 实机金丝雀 | `python tests/canary_real.py` | 通过（PID `154008`）：`154008!` 后心跳 `12 -> 12` 停止，冻结态 `snow_hide_window` 返回 `TARGET_FROZEN_WINDOW_UNSAFE` 且通道未阻塞，`154008%` 后 `12 -> 13` 恢复；`-`/`+` 仅枚举到真实 Tk 窗口（`windows_found=1`），独立 Win32 可见性与 `list_processes.window_visible` 一致；`snow_hide_all`/`snow_restore_all` 通过；server 退出码 0、stderr 为空；目标已终止（证据 `%TEMP%\hsfreezer-plus-mcp-canary-20261220-200455.json`） |
| CLI 实机金丝雀 | `python tests/canary_cli_real.py` | 通过（PID `160524`）：`freeze` 后心跳 `11 -> 11` 停止、`unfreeze` 后 `11 -> 12` 恢复；`hide-window`/`show-window` 独立 Win32 可见性 `false`/`true`；`freeze 4` 返回退出码 4 与 `PROTECTED_PROCESS`；审计记录含目标 PID 的 freeze/unfreeze/hide_window/show_window（证据 `%TEMP%\hsfreezer-plus-cli-canary-20261220-200915.json`） |
| MCP stdio 伪通道 E2E | 单测 `tests/test_stdio_e2e.py` | 通过：子进程 stdio 的 `initialize` → `notifications/initialized` → `tools/list` → `hfc_status`/`list_processes`/`snow_freeze`/`snow_unfreeze`/`snow_hide_window` 往返，task 写入仅格式一 |

实机证据文件（本机临时目录）：

- `%TEMP%\hsfreezer-plus-mcp-canary-20261220-200455.json`
- `%TEMP%\hsfreezer-plus-cli-canary-20261220-200915.json`
- 默认审计日志：`%LOCALAPPDATA%\HsFreezer-plus\audit.log`

## 待办与待确认

- 待协调者红队复审；通过后再合入 `plus` 分支并按 `-plus-YYYYMMDD` 打版本/发布（本轮不做）。
- 上游 `pythonw` 对「已冻结窗口隐藏」阻塞的内部实现无法从源码确认（上游主程序不含源码）；当前通过服务层拒绝已知冻结目标、组合工具顺序与文档警示规避。对「已被本会话之外冻结」的目标无法从进程信息可靠判断状态，仍需在文档/工具描述中警示先确认或先解冻。
- 非管理员用户对 `C:\Program Files\Common Files\HFComponents` 无写权限时会返回 `TASK_WRITE_DENIED`；是否提供提权运行说明或自定义安装路径支持待确认（本轮不更改系统 ACL）。
- CLI 是短生命周期进程，`status.tracked_targets` 只反映同一进程内跟踪目标（CLI 通常为空）；MCP 在会话生命周期内保留跟踪。是否需要跨进程持久化冻结跟踪未定（会增加状态文件副作用，默认不做）。

## 文档链接

- [README.plus.md](../README.plus.md)
- [docs/guide.md](guide.md)
- [AGENTS.plus.md](../AGENTS.plus.md)
