# HsFreezer-plus 仓库规则（本仓自有）

本文件是本 fork 的 `-plus` 自有规则；上游 `README.md` 等镜像文件保持原样，不写入本规则。

## 分支与发布

- `main` 保持 upstream 干净镜像，不提交任何 `-plus` 改动。
- 日常开发在 `local-dev`，提交描述使用中文，可多次小提交。
- 发布分支为 `plus`，版本后缀约定 `-plus-YYYYMMDD`；合入 `plus`、打 tag、发 release 必须等待协调者红队终审通过后执行。
- 推送 `origin local-dev` 使用普通 push，禁止强推。

## 文件与许可边界

- 不得修改上游镜像文件：`README.md`、`AutoUD`、`CppSuspendDemo.cpp`、`PythonSuspendDemo.py`。
- 新增文档与代码放独立文件/目录：`README.plus.md`、`docs/`、`mcp_server/`、`tests/`、`snowctl.py`、`AGENTS.plus.md`。
- 上游无 LICENSE，不得重新许可或再分发上游二进制；不要为本仓擅自添加覆盖上游的 LICENSE。
- 严禁把密钥、凭据、令牌或用户敏感数据写入仓库或日志。

## 实现约束

- Python 3 纯标准库优先、零重型依赖；MCP 为 stdio JSON-RPC 2.0 薄壳，CLI 为短生命周期入口，两者必须复用 `mcp_server/hfsfreezer.py`，不得复制或放宽核心规则。
- 不引入常驻服务、后台守护进程、计划任务或系统配置写入。
- 真实操作只写 HFComponents `task` 文件格式一（`<PID><标记>`，标记仅 `!%+-`）；**严禁**把用户输入拼成 Python 代码走格式二。
- 写 `task` 必须同目录临时文件 + **不覆盖目标的原子重命名**（Windows `os.rename`，目标存在时 `FileExistsError` → `TASK_ALREADY_PENDING`）+ 等待消费确认；超时撤回前必须读取当前 `task` 内容并与本次载荷比对，仅内容相同才删除，内容已变不得删除并返回诊断。不得覆盖已存在的待处理 `task`。
- 保护名单、PID<=4、HFComponents 目录进程、调用进程自身及父进程链保护必须保持硬编码并有单测；`python`/`pythonw` 路径未知时 fail-closed。不得为特定测试或便利放宽保护。
- 保护目录包含 HFComponents、task 目录与 `C:\HsFreezer`；路径规范化必须解析相对路径、符号链接/联接点、8.3 短路径与 `\\?\` 前缀。
- 按名称操作必须精确全匹配且唯一，不得猜测；任何失败返回结构化错误，不静默吞。
- 只执行冻结/解冻/隐藏/显示与查询，不自动杀进程、删文件或写系统配置。
- 冻结窗口安全：不得对已知冻结（tracked 未解冻）目标下发 `-`/`+`（返回 `TARGET_FROZEN_WINDOW_UNSAFE`）；重复 `snow_hide_all` 必须幂等跳过；组合工具保持先隐藏后冻结、先解冻后显示的顺序；窗口枚举排除 IME/Tk 隐藏辅助窗口；`tracked_targets` 的 `hidden_by_mcp`/`window_visible` 必须与组合操作结果一致。
- 审计日志默认 `%LOCALAPPDATA%/HsFreezer-plus/audit.log`（可用 `HFC_AUDIT_LOG` 覆盖，但不得指向 task 文件），记录时间、动作、目标 PID/名称、结果；查询与 `NO_WINDOW` 跳过路径也不得静默忽略审计失败（显式返回 `AUDIT_LOG_FAILED`）。
- 环境变量覆盖（`HFC_TASK_DIR`、`HFC_AUDIT_LOG`、`HFC_TASK_TIMEOUT_SEC`）仅用于配置与离线单测，默认值保持本机真实路径。
- 组合工具顺序：`snow_hide_all` / `hide-all` 先隐藏 `-` 后冻结 `!`；`snow_restore_all` / `restore-all` 先解冻 `%` 后显示 `+`。改动顺序前先实机验证上游行为。

## 验证与安全

- 改核心/协议/CLI 后必须运行 `python -m unittest discover -s tests -v`，新增安全边界必须补单测。
- 实机金丝雀（`tests/canary_real.py`、`tests/canary_cli_real.py`）只允许操作脚本自建的无害测试进程；严禁触碰正在运行的游戏、模拟器、浏览器、ADB、用户进程或其他仓库。
- 实机探测发现异常（如 task 未消费）要保留命令、证据与审计日志，如实报告，不得伪装修复或绕过权限。
- 功能、需求、流程变化同步更新 `README.plus.md`、`docs/project.md`、`docs/guide.md`。
