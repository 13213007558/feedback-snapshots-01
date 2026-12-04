# 回归报告 FB-20261205-WORK-57250：钩子中断后的暂存恢复收尾

- 生成时间（UTC）：2026-12-04T17:52:46Z
- 结论：**全部判据通过 ✅**
- 活场景工作目录（含 `.git`，位于临时区）：`/tmp/claude-501/fb57250-regression-q23cum1_`
- 受控仓库：`/tmp/claude-501/fb57250-regression-q23cum1_/case-repo`
- 恢复状态目录：`/private/tmp/claude-501/fb57250-regression-q23cum1_/pre-commit-home/staged-recovery`
- 持久核对副本：工作区完整终态见 `artifacts/1-worktree/full-worktree/`，索引树导出见 `artifacts/2-staged/staged-tree/`。
- 完整活场景归档（含 `.git` 与恢复状态）：`case-repo-workdir.tar.gz`。
- 被中断的恢复运行：`20261204T175245Z-3000-96f8cdbc`

## 场景与中断点

1. 基线提交后，把 `tracked.txt` 的暂存内容设为 S（`tracked file staged line`）并 `git add`。
2. 开发者在工作区保留**原有未暂存编辑 U**：追加 `user unstaged edit: USER_UNSTAGED_EDIT_FB57250`；最终内容 sha256 `206744d0aa059711…`。
3. 真实 `pre-commit run`（子进程 `driver_run_check.py`）进入带日志的 `staged_files_only`：U 被存为运行目录内的校验补丁，工作区 checkout 回暂存树 S。
4. 本地钩子 `hooks/rewrite_hook.sh` **确实写入** `hook-target.txt`（内容含 `HOOK_ACTION_WRITE_FB57250`，sha256 `8aef5c830c8b1cab…`），随后 `sleep 30`。
5. 监督进程轮询到与预期完全一致的钩子落盘内容后，才对整个进程组发 `SIGKILL`；中断严格发生在钩子写文件之后、恢复 `finally` 之前。

## 判据结果

| 判据 | 内容 | 结果 | 证据 |
| --- | --- | --- | --- |
| `E01-interrupt-after-hook-write` | SIGKILL is delivered only after the hook file matches the expected written content | ✅ | hook content observed after 0.33s; process alive=True |
| `E01b-kill-result` | interrupted process dies from SIGKILL | ✅ | wait returncode=-9 |
| `E02-hook-write-durable` | the hook modification survives the kill on disk | ✅ | hook-target.txt sha256=8aef5c830c8b1cab3d4684d4d9cb44691f4e7e90caab807fbecff2c872a52ccf expected=8aef5c830c8b1cab3d4684d4d9cb44691f4e7e90caab807fbecff2c872a52ccf |
| `E03-user-edit-cleared-into-patch` | the user unstaged edit is out of the worktree and preserved in the saved patch | ✅ | tracked.txt content after kill equals staged S (user marker absent from worktree) |
| `E04-journal-created` | the instrumented run left exactly one in-progress journal | ✅ | run dirs=['20261204T175245Z-3000-96f8cdbc'] |
| `E04b-journal-in-progress-dead-owner` | journal records the killed pid and that pid is now gone | ✅ | status=in_progress pid=3000 driver_pid=3000 alive=False |
| `E03b-patch-carries-user-marker` | the saved patch contains the original user marker and matches the journal checksum | ✅ | patch bytes=193 sha256=2b832c8556c908c0f9cf4b8c2bde977d22962a4cdb27ebf9ba7d3ad55bf7e943 |
| `E05-index-untouched-at-interrupt` | the index still equals the baseline staged tree after the kill | ✅ | write-tree=61d9e561860fab5bf956bd54e336c82cb079913b baseline=61d9e561860fab5bf956bd54e336c82cb079913b index blob=7d9d19c2052dab96c1aad43aa903f1e2aae3e955 |
| `E06-startup-probe-ok` | fresh-process startup reader exits 0 | ✅ | rc=0 stderr= |
| `E06b-stale-run-fenced-not-resumed` | next startup classifies the killed run stale and quarantines it without applying its patch | ✅ | {"runs": [{"run_id": "20261204T175245Z-3000-96f8cdbc", "classification": "fenced_quarantined", "status": "fenced", "location": "quarantine"}], "fence_actions": [{"destination_dir": "/private/tmp/claude-501/fb57250-reg… |
| `E06c-startup-does-not-mutate-worktree` | the startup fence neither applies the old patch nor touches files | ✅ | tracked==S: True; active run dirs=[] |
| `E07-closure-criteria-pass` | every closure criterion (integrity, index, provenance, apply, post-checks) holds | ✅ | patch_integrity=True; repository_present=True; staged_index_unchanged=True; hook_write_observed_after_interrupt=True; user_edit_captured_in_patch=True; user_edit_cleared_from_residue_worktree=True; user_patch_applies=… |
| `E08-user-unstaged-edit-restored` | the original unstaged edit U is restored verbatim in the worktree | ✅ | sha256=206744d0aa0597119c108ed9db481b7c8250409cefdde22ed04e683fce94accc expected=206744d0aa0597119c108ed9db481b7c8250409cefdde22ed04e683fce94accc |
| `E09-hook-action-retained-distinguishable` | the hook write H survives and is attributed separately from U | ✅ | hook sha256=8aef5c830c8b1cab3d4684d4d9cb44691f4e7e90caab807fbecff2c872a52ccf; attribution={"user_unstaged_edit": {"evidence": "user-unstaged.patch", "paths": ["tracked.txt"]}, "hook_action": {"evidence": "hook-action.… |
| `E10-staged-content-preserved` | closure leaves the staged/index content exactly at baseline S | ✅ | tree=61d9e561860fab5bf956bd54e336c82cb079913b base=61d9e561860fab5bf956bd54e336c82cb079913b |
| `E11-next-startup-terminal-state` | the next launch after closure reads only terminal run state with no incomplete recovery to take over | ✅ | runs=[{"run_id": "20261204T175245Z-3000-96f8cdbc", "status": "finalized", "classification": "completed"}] |
| `E12-artifacts-1-worktree` | bundle present: artifacts/1-worktree | ✅ | missing=[] |
| `E12-artifacts-2-staged` | bundle present: artifacts/2-staged | ✅ | missing=[] |
| `E12-artifacts-3-next-startup-state` | bundle present: artifacts/3-next-startup-state | ✅ | missing=[] |

收尾内部判据（`artifacts/4-closure/closure-report.json`）：

- `patch_integrity`：通过 — saved user-unstaged patch exists and matches journal checksum
- `repository_present`：通过 — run journal points at a git repository: /private/tmp/claude-501/fb57250-regression-q23cum1_/case-repo
- `staged_index_unchanged`：通过 — `git write-tree` equals the baseline staged tree recorded before the interruption window
- `hook_write_observed_after_interrupt`：通过 — residue worktree diff carries the hook-written file: hook-target.txt: changed=True; hook-target.txt: marker 'HOOK_ACTION_WRITE_FB57250' present=True
- `user_edit_captured_in_patch`：通过 — the saved patch contains the original unstaged user edits (markers: USER_UNSTAGED_EDIT_FB57250)
- `user_edit_cleared_from_residue_worktree`：通过 — interrupted worktree no longer carries the unstaged edit before patch reapplication: tracked.txt: marker absent=True
- `user_patch_applies`：通过 — patch application via direct
- `user_unstaged_edit_restored`：通过 — original unstaged edits are back in the worktree: tracked.txt: marker=True sha256=206744d0aa0597119c108ed9db481b7c8250409cefdde22ed04e683fce94accc sha_matches=True
- `hook_action_retained`：通过 — hook-written changes remain in the worktree and were not rolled back: hook-target.txt: marker=True hash_unchanged=True
- `staged_content_preserved`：通过 — closure never stages or rewrites the index; staged tree matches the baseline
- `provenance_distinguishable`：通过 — user edits provenance=tracked.txt; hook action provenance=hook-target.txt; disjoint files

## 三项保留结果（核对入口）

- **工作区** `artifacts/1-worktree/`：收尾后的 `worktree-vs-index.diff`、`status-short.txt`、`files/tracked.txt`（U 已回来）与 `files/hook-target.txt`（H 保留）、`file-manifest.json`。两个动作在 diff 中分别来自不同文件，可按归属辨认。
- **暂存内容** `artifacts/2-staged/`：`cached-vs-head.diff`（相对 HEAD 只有 S）、`ls-files-stage.txt`、`write-tree.txt`、原始 `index`、`staged-tree/`（索引树导出）。收尾前后 `write-tree` 均为 `61d9e561860fab5bf956bd54e336c82cb079913b`。
- **下次启动读出的状态** `artifacts/3-next-startup-state/`：新进程执行 `python -m pre_commit.staged_recovery startup` 写出的 `startup-state.json`（把被杀运行判为 `stale_interrupted` 并围栏到 `quarantine/`，`patch_applied=false`）、`startup-stdout.txt`、围栏后的 `recovery-root-after-startup/` 快照，以及收尾后的 `startup-state-after-closure.json`（终态 `finalized`，无待接手恢复）。

## 未暂存编辑与钩子动作的去向

- 原有未暂存编辑 U（`tracked.txt` 中的 `USER_UNSTAGED_EDIT_FB57250`）：中断时被保存在日志运行目录的 `user-unstaged.patch`（sha256 记入 journal）；下次启动只围栏不应用；判据收尾校验补丁完整性与索引基线后应用，最终原样回到工作区 `tracked.txt`，**未进入暂存区**。
- 钩子动作 H（`hook-target.txt` 中的 `HOOK_ACTION_WRITE_FB57250`）：SIGKILL 后仍在工作区，收尾时作为 `hook-action.diff` 证据固定；应用 U 不触碰该文件，钩子写入被保留且哈希不变，**也未进入暂存区**。
- 暂存区 S 全程未被钩子或恢复逻辑改写：`git write-tree` 前后一致，`git diff --cached` 不含 U/H 标记。

## 复现

```sh
# 从仓库根目录（使用已安装依赖的 .venv）
.venv/bin/python testing/regression/run_interruption_regression.py
# 或指定输出目录（pytest 回归使用临时目录）
.venv/bin/python testing/regression/run_interruption_regression.py --output /tmp/fb57250-regression
```

自动化回归：`pytest tests/staged_recovery_test.py tests/staged_recovery_interruption_test.py -q`

