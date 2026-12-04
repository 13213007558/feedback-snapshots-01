# 验收记录：已装环境接单前的用途范围

- 题目：FB-20261205-WORK-57249（原始题 FB-20261130-SEC7558-107）
- 仓库：`pre-commit`（种子提交 `f01a7fd`，pre-commit 4.7.0，Python 3.12.11）
- 复现命令：`.venv/bin/python acceptance/run_two_jobs.py`
- 机器可读结果：`acceptance/record/scenario-result.json`
- 原始日志：`acceptance/record/logs/`；实物证据：`acceptance/record/evidence/`

## 场景构造

两条 CI 作业对应两个相互独立的 git 项目 `job-a/`、`job-b/`，共用同一个
`PRE_COMMIT_HOME`（`$TMPDIR/approval-two-jobs/pre-commit-home`），因此两个
项目的 `language: python` 本地钩子解析到**同一个已安装环境**：

```
/private/tmp/claude-501/approval-two-jobs/pre-commit-home/repon2oui9lw/py_env-python3.12
```

两个项目的钩子集合与安装键完全相同（`count-shared`、`count-guarded`，均为
`language: python`、无额外依赖）。区别只在按项目的用途批准：

- 作业 A（`.pre-commit-config.yaml` 的 `approvals`）：批准 `count-shared`
  与 `count-guarded`，用途均为 `ci`。
- 作业 B：同一套钩子、同一个缓存环境，但 `approvals` 只保留
  `count-shared`，**少一项 `count-guarded` 批准**。

每个钩子进程启动时向共享计数文件 `hook-executions.jsonl` 追加一条记录
（钩子 id + PID + Python 版本），这是“钩子实际执行次数”的地面真值；
框架另写只增审计台账 `approval-audit.jsonl`（`hook_executed` /
`approval_decision` 事件）。

## 1. 钩子实际执行次数

以钩子自身计数文件为准（`acceptance/record/evidence/hook-executions.jsonl`，
本次运行共 5 次真实进程启动，PID 分别为 92504/92511/92575/92593/92600）：

| 阶段 | `count-shared` 累计 | `count-guarded` 累计 | 说明 |
| --- | ---: | ---: | --- |
| 作业 A 首次运行后 | 1 | 1 | 两个钩子各真实执行 1 次，作业通过并建立缓存 |
| 作业 B 运行后 | 2 | **1（不增加）** | 缺批准的 `count-guarded` 在执行入口被拦截，进程从未启动 |
| 作业 A 缓存复用重跑后 | 3 | 2 | 同一缓存环境再次通过，未重新安装 |

框架审计台账的 `hook_executed` 计数在“两份作业”节点与地面真值完全一致：

```json
{"count-shared": 2, "count-guarded": 1}
```

作业 B 对 `count-guarded` 只产生一条 `approval_decision(allowed=false)`
事件，没有任何对应的 `hook_executed` 事件；审计中唯一的拒绝记录为：

```json
{
  "event": "approval_decision",
  "allowed": false,
  "hook_id": "count-guarded",
  "purpose": "ci",
  "fingerprint": "1bed1a794d537e53",
  "env_path": "/private/tmp/claude-501/approval-two-jobs/pre-commit-home/repon2oui9lw/py_env-python3.12",
  "reason": "no approval for hook `count-guarded` for purpose 'ci'; an installed environment is not an execution authorization"
}
```

## 2. 第二次作业的结果

作业 B 的预检命令 `pre-commit approval-check --purpose ci` 在真正发起运行前
即对账出缺失批准，退出码 **1**（日志 `logs/approval-check-b.log`）：

```text
Approval reconciliation (purpose='ci', policy=config):
[APPROVED] count-shared   purpose=ci  cached=yes fp=1bed1a794d537e53 env=.../repon2oui9lw/py_env-python3.12
[DENIED  ] count-guarded  purpose=ci  cached=yes fp=1bed1a794d537e53 env=.../repon2oui9lw/py_env-python3.12
    reason: no approval for hook `count-guarded` for purpose 'ci'; an installed environment is not an execution authorization
1/2 hook(s) lack approval for purpose 'ci'; `pre-commit run` will block them before execution.
```

随后实际执行 `pre-commit run --all-files --purpose ci`（日志
`logs/job-b-run.log`），退出码 **1**；已批准的 `count-shared` 正常
`Passed`，缺批准的 `count-guarded` 在调用钩子进程之前被门禁拦截：

```text
Count shared hook........................................................Passed
Count guarded hook..............................................Approval Denied
- hook id: count-guarded
- approval denied: no approval for hook `count-guarded` for purpose 'ci'; an installed environment is not an execution authorization
```

即：第二次作业结果为**失败（退出码 1，批准拒绝）**，且被拒钩子的真实执行
计数增量为 0。

## 3. 仍可复用的环境

被拒作业没有破坏或删除共享缓存。作业 B 之后再次运行作业 A
（`logs/job-a-replay.log`）退出码 **0**，输出两个钩子均 `Passed`，日志中
**没有** `Installing environment`（`reinstalled=False`），解析到的环境路径
与首次完全相同：

```
/tmp/claude-501/approval-two-jobs/pre-commit-home/repon2oui9lw/py_env-python3.12
```

该环境的健康对账（`evidence/environment-manifest.txt`）：

- `pyvenv.cfg` 存在，`version_info = 3.12.11.final.0`，`virtualenv = 21.15.14`；
- `.install_state_v2` 标记存在；
- `<env>/bin/python --version` → `Python 3.12.11`；
- 作业 A 事后的 `approval-check` 显示两个钩子均 `cached=yes`、`APPROVED`
  （`logs/approval-check-a-after.log`）。

结论：安装缓存（Store 状态）与按项目、按用途的运行批准是两个独立状态；
环境即使已被作业 A（或别处）装好，作业 B 仍须在实际执行入口通过本项目的
批准对账；未获批准的钩子不执行、不计次，而同一环境继续为已批准的作业
A 复用。

## 校验

- 场景脚本内置 13 项断言，本次运行 `ALL CHECKS PASSED`，驱动退出码 0。
- 新增回归测试 `tests/commands/test_approvals.py`：14 项全部通过
  （`.venv/bin/python -m pytest tests/commands/test_approvals.py`）。
- 相邻既有测试：`tests/commands/run_test.py` 96 passed（唯一失败为沙箱
  禁止 `openpty` 的 `color=True` 用例，与本改动无关）；
  `tests/main_test.py`、`tests/commands/validate_config_test.py`、
  `tests/clientlib_test.py` 共 95 passed / 1 skipped；
  `tests/repository_test.py` 中依赖联网装包/PTY 的用例在本沙箱受限，
  其余通过（用本地 wheelhouse 离线后安装类用例亦可通过）。
