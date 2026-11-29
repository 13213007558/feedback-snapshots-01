# rarfile 外部解包程序接入约定（按任务批准）

## 1. 背景与约束

归档接收机只批准**一种**外部解包程序。与此同时，后台“查看目录”的能力在
**没有任何外部工具**时也必须可用。

rarfile 的工作方式决定了这两点可以同时满足：

- RAR 的头部（成员名、大小、压缩方式、目录标志、加密标志、重定向信息）完全由
  纯 Python 解析，`RarFile(...)` 构造与 `namelist()` / `infolist()` 不启动任何进程。
- 只有“取成员数据”才可能启动外部程序，且所有真实子进程都经过唯一汇合点
  `rarfile.backend.custom_popen`：
  - 可用性探测 `ToolSetup.check()`（执行 `-?` / `--version` / `i` 等）；
  - 真正提取 `PipeReader._open_extfile()` 与 `rar3_decompress()`。
- `rarfile.backend.tool_setup()` 会把选中的工具缓存在**进程级全局**
  `CURRENT_SETUP`。同一进程先处理一个归档、再接下一个任务时，这个缓存会跨任务
  残留，因此它只能代表“历史探测结果”，绝不能当作当前任务的启动许可。

接入层 `rar_gateway` 在 `custom_popen` 这个唯一汇合点加了一道**按任务**的批准门
（`ToolGate`），并同时修补 `backend`、`format`、`stream` 三个模块里
`from .backend import custom_popen/tool_setup` 绑定的名字（只改 `backend` 不够，
后两者在导入时已各自绑定）。

## 2. 三类成员及处理方式

分类函数：`rar_gateway.policy.classify_member(info)`，判定条件与
`CommonParser.open`（`src/rarfile/format.py:421`）严格对齐。

| 成员类别 | 判定条件 | rarfile 内部路径 | 是否需要外部程序 | 无工具时 |
|---|---|---|---|---|
| `directory` 目录/元数据 | `info.is_dir()` | 仅头部解析，无数据负载 | 否 | 始终可用 |
| `direct` 可直读文件 | `compress_type == RAR_M0` 且无密码标志 且 `file_redir is None` 且为普通文件 | `DirectReader`，纯 Python 直接从归档字节读取 | 否 | 始终可读 |
| `external` 需外部程序 | 压缩（M1..M5）、或加密（含“M0 但加密”）、或重定向/符号链接等 | `PipeReader` / 临时 rar 经 `tool_setup()` + `custom_popen` | 是，且必须当前任务批准 | 拒绝并返回 `RarCannotExec` |

注意：**只看压缩方式会误判**。例如 `test/files/rar5-psw.rar` 中存在
`compress_type == RAR_M0` 但带密码标志的成员，它仍属于 `external`，因为
`DirectReader` 不解密。

## 3. 批准模型（每个任务独立）

`JobPolicy.create(job_id, approved_tools, detectable_tools=None)`：

- `approved_tools`：该任务**允许启动**的可执行文件白名单（允许集合）。接收机只
  批准一种工具时，这里就只放一个名字。
- `detectable_tools`：探测时认为“已安装且可正常应答”的工具，仅用于模拟工具是否
  在位，**不授予任何启动权限**。缺省等于 `approved_tools`。

门 `ToolGate` 对每次 `custom_popen(cmd)` 的处理：

1. 用命令参数判定是 `probe` 还是 `spawn`（依据各后端 `check_cmd`，不依赖可执行
   名，因此 `7z` 与 `7zz` 的 `i` 探测都能正确识别）。
2. `probe`：记录到当前任务的事件；不在 `detectable_tools` 则抛 `RarCannotExec`，
   使 rarfile 继续尝试下一个后端。探测成功**不**产生启动许可。
3. `spawn`（真正提取）：
   - 没有活动任务 → 拒绝（`No active job`）；
   - 工具不在当前任务 `approved_tools` → 记录一次 `denied` 并拒绝；
   - 否则记录一次 `allowed` 启动并交给 Popen（生产为真实进程，测试为记录型替身）。
4. 进入/退出任务时清空 `CURRENT_SETUP`，强制重新探测，避免复用上一任务的选择。

核心安全性质：**即使探测成功，真正启动的程序也必须持有当前工作的批准。**
历史任务 A 对 `bsdtar` 的批准与启动，不会让收紧后的任务 B 通过。

## 4. 接入决策表

| 场景 | 探测结果 | 当前任务批准 | 接入层动作 | spawn 计数 | 观测归属 |
|---|---|---|---|---|---|
| 只列目录 / 读元数据 | 不探测 | 任意（含空） | 纯 Python 解析，不调用 `custom_popen` | 0 | 当前任务，无工具也保留结果 |
| 读 `direct`（存储、无密码、无重定向） | 不探测 | 任意（含空） | 走 `DirectReader` 直读 | 0 | 当前任务，无工具也可读 |
| 读 `external`，工具在位且已批准 | 成功 | 含该工具 | 允许启动，返回数据 | +1（allowed） | 当前任务的真实执行 |
| 读 `external`，工具在位但未批准 | 成功 | 不含该工具 | 抛 `RarCannotExec`，记录拒绝 | 0（denied=1） | 探测=历史能力；拒绝=当前任务 |
| 读 `external`，首选工具暂不可用、回退工具已批准 | 首选失败、回退成功 | 含回退工具 | 回退到已批准工具启动 | 回退工具 +1 | 当前任务 |
| 读 `external`，回退工具在位但未批准 | 回退工具探测成功 | 不含回退工具 | 抛 `RarCannotExec`，拒绝启动 | 0（denied=1） | “在位”仅历史探测，不构成许可 |
| 加密成员未提供密码 | 不启动 | —— | 公共入口先抛 `PasswordRequired` | 0 | 当前任务 |
| 无活动任务却要求外部提取 | —— | 无 | 抛 `RarCannotExec(No active job)` | 0 | 当前任务（拒绝） |

## 5. 观测语义：哪些适用于当前工作，哪些只是历史

`ToolEvent` 区分 `kind="probe"` 与 `kind="spawn"`，并带 `job_id`、`allowed`、
`reason`、完整命令行。

- **probe 事件 = 历史/能力事实**：只回答“这个可执行文件现在是否安装、能否正常
  应答”。它可以跨任务重复出现（任务 B 仍能看到 `bsdtar` 探测成功），但**不证明
  任何任务执行过解压**，也不授予当前任务任何权限。
- **spawn 事件 = 当前任务动作**：只有 `allowed` 的 spawn 才真正创建了进程，是
  证明“当前工作使用了外部程序”的唯一依据。`JobPolicy.spawn_count()` 只统计
  allowed spawn；`denied_spawns()` 记录被拦截的尝试。
- 事件按 `job_id` 分区：任务 B 的事件里不会混入任务 A 的启动；替身工厂
  `RecordingPopenFactory.calls` 另存一份进程级流水，用于核对“全进程真实启动总数”，
  从而验证 A 的一次启动没有被 B 继承。

判定口径：

- 适用于**当前工作**的观测：当前 `job_id` 下的 allowed/denied spawn、当前任务对
  成员的分类与直读结果、列目录结果。
- 只表明**历史探测结果**的观测：所有 probe 事件、`CURRENT_SETUP` 的存在本身、
  其它 `job_id` 名下的 spawn。
