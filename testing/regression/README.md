# FB-20261205-WORK-57250 中断恢复回归

对应任务：发布机运行检查被运维中断、钩子在写文件后被杀；需要有判据的暂存恢复收尾，
区分用户原有未暂存编辑与钩子动作，并保证下次启动不会接手前一次未完成的恢复。

## 运行

```sh
# 端到端场景：真实 pre-commit run 子进程 -> 钩子写文件后 SIGKILL 进程组
# -> 新进程读取并围栏启动状态 -> 判据收尾 -> 冻结三项产物
.venv/bin/python testing/regression/run_interruption_regression.py

# 自动化测试（单元判据 + 端到端子进程）
pytest tests/staged_recovery_test.py tests/staged_recovery_interruption_test.py -q
```

脚本参数：

- `--output DIR`：持久产物目录，默认 `regression-results/FB-20261205-WORK-57250`
  （位于仓库工作区，供人工核对）。
- `--workdir DIR`：活场景仓库与 `PRE_COMMIT_HOME`，默认在 `$TMPDIR` 下新建目录
  （沙箱/本机策略可能禁止在仓库工作区内写 `.git`）。

退出码为 0 当且仅当全部判据通过；`result.json` 记录每条判据的 id、结论与证据。

## 场景状态（标记固定，便于核对）

| 角色 | 文件 | 内容标记 | 中断时位置 | 收尾后位置 |
| --- | --- | --- | --- | --- |
| 暂存内容 S | `tracked.txt` | `tracked file staged line` | 索引 | 索引不变（`git write-tree` 全程一致） |
| 用户未暂存编辑 U | `tracked.txt` | `USER_UNSTAGED_EDIT_FB57250` | 被存入运行目录 `user-unstaged.patch`，工作区已 checkout 回 S | 判据校验后应用补丁，原样回到工作区，未暂存 |
| 钩子动作 H | `hook-target.txt` | `HOOK_ACTION_WRITE_FB57250` | 钩子落盘后进程组被 SIGKILL，改动留在工作区 | 保留在工作区（哈希不变），证据存 `hook-action.diff`，未暂存 |

中断点由监督进程轮询到 `hook-target.txt` 与预期完整内容逐字节一致后才触发
`SIGKILL`（`wait` 返回 `-9`），因此中断严格位于“钩子确实写过文件”之后、
`staged_files_only` 的恢复 `finally` 之前。

## 三项保留结果

产物根目录：`regression-results/FB-20261205-WORK-57250/artifacts/`

- `1-worktree/`（工作区）：收尾后的 `worktree-vs-index.diff`（同时含 U、H 两个
  归属不同文件的 hunk）、`status-short.txt`、`files/` 与 `full-worktree/`。
- `2-staged/`（暂存内容）：`cached-vs-head.diff`（相对 HEAD 只有 S）、
  `ls-files-stage.txt`、`write-tree.txt`、原始 `index`、`staged-tree/`
  （`git checkout-index` 导出的索引树）。
- `3-next-startup-state/`（下次启动读出的状态）：全新进程执行
  `python -m pre_commit.staged_recovery startup` 写出的 `startup-state.json`
  （被杀运行分类为 `stale_interrupted` 并围栏到 `quarantine/`，
  `fence_actions[].patch_applied=false`）、stdout/stderr、围栏后的
  `recovery-root-after-startup/` 快照，以及收尾后的
  `startup-state-after-closure.json`（终态 `finalized`，无待接手恢复）。

辅助证据：`0-interrupted/`（杀后残留快照、驱动日志、journal 副本）、
`4-closure/`（收尾判据报告、`hook-action.diff`、终态 journal）。
人工可读报告见产物根目录 `REPORT.md`。

## 实现位置

- `pre_commit/staged_recovery.py`：运行日志（原子 JSON journal + 补丁校验和）、
  启动状态读取与死进程围栏（只隔离不应用）、`finalize_run` 判据化收尾、
  `startup`/`finalize` 命令行。
- `pre_commit/staged_files_only.py`：恢复窗口接入 journal；进入上下文时先围栏
  陈旧运行；正常退出时把运行标记为 `finalized`。无 journal 的旧调用路径行为不变。
- `tests/staged_recovery_test.py`：分类/围栏/收尾/篡改拦截/遗留补丁等单元测试。
- `tests/staged_recovery_interruption_test.py`：本场景的 pytest 端到端回归。
