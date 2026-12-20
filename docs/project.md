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
2. **task 通道只走格式一**：`format_task_line` 仅允许 `[1-9][0-9]*[!%+-]\n`；先在同目录写 `.plus-task-*.tmp`、`fsync` 后 `os.replace` 为 `task`；拒绝覆盖已存在的 `task`；轮询等待消费，超时尝试撤回并返回 `TASK_NOT_CONSUMED` 诊断（含 `task_existed_at_timeout`、`withdrawn`、`hint`）。格式二在实现层面完全禁用。
3. **硬编码安全红线**：PID<=4；系统关键/雪藏自身保护名单；HFComponents/task 目录下进程保护（`python`/`pythonw` 路径未知时 fail-closed）；当前 MCP/CLI 进程自身及父进程链保护。名称解析全匹配且全系统唯一，同名多进程返回歧义与候选 PID，不猜测。所有失败返回结构化错误并写审计日志。
4. **组合工具顺序**：`snow_hide_all` / `hide-all` = 先隐藏窗口 `-`，确认后再冻结 `!`；`snow_restore_all` / `restore-all` = 先解冻 `%`，再显示窗口 `+`。顺序调整依据上述实机上游行为；两者复用同一底层 `_do_freeze` / `_do_unfreeze` / `_do_window_action`。
5. **窗口语义**：`has_window` 表示存在相关顶层窗口（可见或带标题的隐藏窗口），`window_visible` 表示其中存在可见窗口；`list_processes` 按 `window_visible`、`has_window`、内存降序排序。
6. **CLI 退出码**：`0` 成功、`1` 内部错误、`2` 参数错误、`3` 目标解析错误（`PROCESS_NOT_FOUND`/`AMBIGUOUS_PROCESS_NAME`/`NO_WINDOW`）、`4` 受保护进程（`PROTECTED_PROCESS`）、`5` task 通道错误（`TASK_*`/`PROCESS_SNAPSHOT_FAILED`/`UNSUPPORTED_PLATFORM`）、`6` 审计日志错误（`AUDIT_LOG_FAILED`）。`--json` 时成功与错误均写 stdout 的 `{"ok": ...}` JSON。
7. **审计日志**：默认 `%LOCALAPPDATA%/HsFreezer-plus/audit.log`，可用 `HFC_AUDIT_LOG` 覆盖；JSON Lines 包含 `time`、`action`、`target_pid`、`target_name`、`result`、`code`、`message` 及动作附加字段。查询（status/list）也记录；写入失败返回 `AUDIT_LOG_FAILED`。
8. **环境覆盖**：`HFC_TASK_DIR` 覆盖 task 目录（离线单测用），`HFC_TASK_TIMEOUT_SEC` 覆盖消费超时（默认 10 秒），`HFC_AUDIT_LOG` 覆盖审计日志路径。
9. **Git 与版本规范**：`main` 保持 upstream 干净镜像；`local-dev` 承载全部改动（中文提交）；完成后推送 `origin local-dev` 非强推；暂不合入 `plus`、不打 tag，待红队终审后按发布分支 `plus`、版本后缀 `-plus-YYYYMMDD` 发版。

## 现状

- 已交付：`mcp_server/hfsfreezer.py`（核心库）、`mcp_server/server.py`（MCP 协议层与 8 工具）、`mcp_server/cli.py` + `snowctl.py`（CLI）、`tests/`（40 项单测 + 两份实机金丝雀脚本）、`README.plus.md`、`docs/project.md`、`docs/guide.md`、`AGENTS.plus.md`、`.gitignore`。
- MCP 工具：`hfc_status`、`list_processes`、`snow_freeze`、`snow_unfreeze`、`snow_hide_window`、`snow_show_window`、`snow_hide_all`、`snow_restore_all`。
- CLI 子命令：`status`、`list`、`freeze`、`unfreeze`、`hide-window`、`show-window`、`hide-all`、`restore-all`，与 MCP 工具一一对应。
- 分支：`local-dev`；已按规范提交并推送 `origin local-dev`。
- 状态：MVP 完成，单测与实机金丝雀均通过；等待协调者红队终审后决定发布。

## 验证记录

| 检查 | 命令 | 结果 |
| --- | --- | --- |
| 定向单测（40 项） | `python -m unittest discover -s tests -v` | 通过：`Ran 40 tests ... OK` |
| MCP stdio 实机金丝雀 | `python tests/canary_real.py` | 通过：真实 `146200!` 后心跳 `6 -> 6` 停止、`146200%` 后 `6 -> 7` 恢复；`-`/`+` 后独立 Win32 可见性 `false`/`true` 且 `list_processes.window_visible` 一致；`snow_hide_all`/`snow_restore_all` 通过；server 退出码 0、stderr 为空；目标已终止 |
| CLI 实机金丝雀 | `python tests/canary_cli_real.py` | 通过：`freeze` 后心跳 `11 -> 11` 停止、`unfreeze` 后 `11 -> 12` 恢复；`hide-window`/`show-window` 独立 Win32 可见性 `false`/`true`；`freeze 4` 返回退出码 4 与 `PROTECTED_PROCESS`；审计记录含目标 PID 的 freeze/unfreeze/hide_window/show_window |
| MCP stdio 伪通道 E2E | 单测 `tests/test_stdio_e2e.py` | 通过：子进程 stdio 的 `initialize` → `notifications/initialized` → `tools/list` → `hfc_status`/`list_processes`/`snow_freeze`/`snow_unfreeze`/`snow_hide_window` 往返，task 写入仅格式一 |

实机证据文件（本机临时目录）：

- `%TEMP%\hsfreezer-plus-mcp-canary-20261220-194138.json`
- `%TEMP%\hsfreezer-plus-cli-canary-20261220-194158.json`
- 默认审计日志：`%LOCALAPPDATA%\HsFreezer-plus\audit.log`

## 待办与待确认

- 待协调者红队终审；通过后再合入 `plus` 分支并按 `-plus-YYYYMMDD` 打版本/发布（本轮不做）。
- 上游 `pythonw` 对「已冻结窗口隐藏」阻塞的内部实现无法从源码确认（上游主程序不含源码）；当前通过工具顺序与文档规避，是否需要在独立 `snow_hide_window` 上增加更强的冻结态防护可待终审决定。
- 非管理员用户对 `C:\Program Files\Common Files\HFComponents` 无写权限时会返回 `TASK_WRITE_DENIED`；是否提供提权运行说明或自定义安装路径支持待确认（本轮不更改系统 ACL）。
- CLI 是短生命周期进程，`status.tracked_targets` 只反映同一进程内跟踪目标（CLI 通常为空）；MCP 在会话生命周期内保留跟踪。是否需要跨进程持久化冻结跟踪未定（会增加状态文件副作用，默认不做）。

## 文档链接

- [README.plus.md](../README.plus.md)
- [docs/guide.md](guide.md)
- [AGENTS.plus.md](../AGENTS.plus.md)

