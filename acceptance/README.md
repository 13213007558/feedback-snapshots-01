# 按项目的钩子用途批准（run-time approval scope）

本目录交付 FB-20261205-WORK-57249 的功能与可复现验收场景。

## 机制：安装缓存 ≠ 执行授权

pre-commit 原本只有“环境是否已安装且健康”这一个状态
（`pre_commit/repository.py::_hook_installed` + `pre_commit/store.py` 的
共享 `PRE_COMMIT_HOME` 缓存）。两条 CI 作业可以复用同一套钩子环境，但
“环境已装好”不能推出“该项目本次运行被授权执行这些钩子”。

本次新增的批准层是与安装状态分离的第二个状态，校验点在**真正调用钩子
进程之前**的执行入口 `pre_commit/commands/run.py::_run_single_hook`：

1. `pre_commit/approvals.py` 定义 `ApprovalPolicy` / `ApprovalEntry`：
   每条批准按钩子 `id` 或 `alias` 匹配，带 `purpose`（指定用途，如 `ci`，
   `*` 为通配），并可选 `environment` 绑定到具体环境指纹/路径。
2. `environment_identity(hook)` 由安装键
   （prefix、language、language_version、additional_dependencies）与解析
   出的环境目录计算 16 位指纹；预检与运行时都用它做“该环境是否用于本
   项目”的对账。
3. `run` 在每个钩子进入实际执行分支时先 `policy.authorize(...)`：
   - 批准 → 写 `hook_executed` 审计事件并调用 `language.run_hook`；
   - 拒绝 → 输出 `Approval Denied` 与原因，返回失败（退出码 1），
     **不启动钩子进程**，不产生执行计数；写 `approval_decision` 拒绝事件。
4. `ApprovalLedger` 把决策与真实执行追加为 JSONL（默认
   `<PRE_COMMIT_HOME>/approval-audit.jsonl`，可用
   `PRE_COMMIT_APPROVAL_AUDIT` 覆盖），跨作业共享，可直接统计真实执行次数。

未配置任何 `approvals`/批准文件时策略为 inactive，行为与上游完全一致。

## 配置契约

在 `.pre-commit-config.yaml` 增加根级 `approvals`（schema 已在
`pre_commit/clientlib.py::CONFIG_SCHEMA` 注册）：

```yaml
repos:
  - repo: local
    hooks:
      - id: count-guarded
        name: Count guarded hook
        entry: python hooks/count_hook.py count-guarded
        language: python
        always_run: true
        pass_filenames: false
approvals:
  - id: count-shared      # 钩子 id 或 alias
    purpose: ci            # 指定用途；缺省为 default；'*' 匹配任意用途
  - id: count-guarded
    purpose: ci
    environment: f3e1c89ed43ed2aa   # 可选：环境指纹前缀/完整指纹/环境路径
```

也可以用独立批准清单（CI 按项目挂载），YAML 为列表或
`{version: 1, approvals: [...]}`：

```sh
pre-commit run --all-files --purpose ci \
  --approval-file /path/to/project-approvals.yaml
# 或环境变量 PRE_COMMIT_APPROVAL_FILE / PRE_COMMIT_PURPOSE
```

新增预检子命令（不安装环境、不执行钩子，只对账并返回退出码）：

```sh
pre-commit approval-check --purpose ci            # 人类可读表格
pre-commit approval-check --purpose ci --json     # 结构化对账
```

`run` / `try-repo` 同样接受 `--approval-file` 与 `--purpose`。

## 复现验收场景

```sh
# 使用仓库自带 .venv（已可编辑安装 pre-commit）
.venv/bin/python acceptance/run_two_jobs.py
```

脚本在 `$TMPDIR/approval-two-jobs`（可用 `--root` 改）生成两个 git 项目与
共享 `PRE_COMMIT_HOME`，依次执行：作业 A 预检 → 作业 A 运行（通过、建缓存）
→ 作业 B 预检（缺批准，退出 1）→ 作业 B 运行（`count-guarded` 被门禁拦截）
→ 作业 A 用同一缓存重跑（无重装、通过）。全部断言通过后写出：

- `acceptance/record/scenario-result.json`：结构化结果（计数、第二次退出码、
  可复用环境路径与指纹、审计事件）；
- `acceptance/record/logs/`：每条命令的完整 stdout/stderr 与退出码；
- `acceptance/record/evidence/`：钩子计数 JSONL、审计 JSONL、环境清单。

本次实测记录见 `acceptance/RECORD.md`。

离线沙箱说明：脚本会把 virtualenv 自带的 setuptools wheel 暂存到
`--root/wheelhouse`，并通过 `PIP_FIND_LINKS` + `PIP_NO_INDEX` 让本地
python 钩子环境的占位包安装无需访问 PyPI；有网络时同样成立（占位包无额外
依赖）。

## 测试

```sh
.venv/bin/python -m pytest tests/commands/test_approvals.py -q
```

覆盖策略匹配（id/alias/purpose 通配/环境绑定）、批准文件解析、config schema、
审计计数、端到端“第二份作业缺一项批准 → 钩子不执行、计数不增、退出 1”、
`approval-check` 命令与 CLI 分发。
