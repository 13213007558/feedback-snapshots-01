# 离线实测报告

所有核对均在无网络、无真实解包进程的条件下进行：外部程序由
`rar_gateway.doubles.RecordingPopenFactory` 的记录型替身承担，不执行任何
`unrar` / `bsdtar` 二进制。夹具使用仓库自带 RAR（`test/files/`）。

运行方式：

```
.venv/bin/python -m pytest tests/test_gateway.py -q      # 13 passed
.venv/bin/python tests/demo_scenario.py                  # 场景演示
```

## 1. 环境事实（实测）

- Python 3.12.11，rarfile 5.0.dev1（本仓库 `src/rarfile`）。
- PATH 中无 `unrar` / `unar` / `7z`；存在系统 `bsdtar`（libarchive）。
- rarfile 默认 `tool_setup(force=True)` 自动选中 `bsdtar` —— 证明“能探测到工具”
  是环境常态，接入层不能把自动探测结果当作授权。
- 无工具条件下，`RarFile(...).namelist()` 与存储成员 `read()` 实测可用；压缩成员
  在没有可用工具时失败。

## 2. 必核项与结果

### 2.1 至少两种可正常读取成员经过的路径（均为 0 次外部启动）

| 成员 | 夹具 | 类别 | 实测路径 | spawn |
|---|---|---|---|---|
| `sub/dir1/file1.txt`（RAR3） | `rar3-subdirs.rar` | direct | `DirectReader` 纯 Python，读出 `b'file1\n'` | 0 |
| `sub/dir1/file1.txt`（RAR5） | `rar5-subdirs.rar` | direct | `DirectReader` 纯 Python，读出 `b'file1\n'` | 0 |
| 多个存储文件（同归档 ≥2 个） | `rar3-subdirs.rar` | direct | 逐个 `read()` 成功，替身 `spawn` 调用为 0，无拒绝记录 | 0 |

对应测试：`test_direct_member_path_for_rar3_and_rar5`、
`test_two_direct_members_read_via_pure_python_with_zero_spawns`。

### 2.2 失去批准后的调用计数（同进程两任务）

`test_approval_withdrawn_blocks_launch_despite_successful_probe` 与
`test_events_are_partitioned_by_job_and_observability_kind`：

- 任务 A（`approved={'bsdtar'}`，工具在位）：探测成功后**恰好 1 次** allowed
  spawn；替身工厂全进程 `spawn` 计数 = 1。
- 任务 B（`approved=()`，但 `detectable={'bsdtar'}`，即工具仍在位、探测仍成功）：
  - `bsdtar` 探测事件 `allowed=True`（能力事实仍在）；
  - 读取压缩成员抛 `RarCannotExec: ... not approved ...`；
  - 任务 B 的 `spawn_count() == 0`，`denied_spawns()` 恰为 1；
  - 全进程真实 `spawn` 总数仍为 1，且归属 A —— B 没有继承 A 的启动。

### 2.3 只列目录时，即使没有任何外部工具也保留的结果

`test_directory_listing_available_without_any_external_tool`
（`approved=()` 且 `detectable=()`，等价于机器上没有任何工具）：

- `namelist()` 仍返回完整成员名（含 `sub/dir1/` 等目录项）；
- `list_members()` 同时给出 `directory` 与 `direct` 分类；
- 替身工厂调用总数 = 0（连探测都不需要），任务 spawn 计数 = 0。

### 2.4 首选工具暂时不可用 / 回退也需批准

- `test_preferred_tool_unavailable_falls_back_within_approved_set`：优先级更高的
  `unrar` 探测失败，回退到已批准且在位的 `bsdtar`，回退工具 allowed spawn = 1。
- `test_fallback_to_unapproved_tool_is_refused`：回退工具 `bsdtar` 探测成功但未在
  批准集合内，启动被拒（spawn=0，denied=1）。探测成功不等于可用。

### 2.5 其它安全边界

- `test_probe_success_does_not_grant_spawn_permission`：仅探测可成功、未批准时
  拒绝启动，替身从不为该任务创建提取进程。
- `test_encrypted_member_raises_password_required_before_any_spawn`：加密成员在
  rarfile 公共入口即抛 `PasswordRequired`，spawn=0；并验证“M0 但加密”归类为
  `external`（`test_classification_matches_rarfile_open_predicate`）。
- `test_no_active_job_refuses_any_external_launch`：无活动任务时，spawn 分支直接
  拒绝（`No active job`），端到端读取也不会启动进程。

## 3. 测试结果汇总

```
13 passed in ~0.05s   （tests/test_gateway.py，完全离线，无真实子进程）
```

观测口径：

- 当前工作可依据：当前 `job_id` 的 allowed/denied spawn、成员分类、直读与列目录
  结果。
- 仅历史探测：所有 probe 事件、`CURRENT_SETUP`、其它 `job_id` 的 spawn。

## 4. 与上游测试的关系

新增文件均为未跟踪文件，未修改 `src/rarfile`。仓库自带测试中，依赖真实
`unrar` 的用例在本机（仅 bsdtar、无 unrar）本就失败，属环境前置缺失；不依赖外部
工具的纯解析/直读基线（`test_format.py`、`test_compat.py`、`test_util.py`）实测
20 passed、5 skipped。
