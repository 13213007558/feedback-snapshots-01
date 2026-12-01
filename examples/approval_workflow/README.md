# 更新激活前的目标批准校验接口（Approval Gate）

发布端用 python-tuf（`tuf.ngclient.Updater`）下载目标，只能证明**下载当时**
字节经过签名元数据校验；“是否准许部署”是另一个服务、另一个决策时刻。
本目录提供交付端使用的明确批准校验接口 `tuf.approval`，并附带一个完全本地、
可重复运行的双版本演示 `demo.py`。

## 核心原则

一条批准（`Approval`）绑定四类证据：审批身份（`approver`）、目标路径
（`target_path`）、字节身份（`TargetFingerprint`：length + 哈希）、批准时的
TUF 信任视图（`TrustEvidence`：各角色版本与委托链）。

交付入口 `ApprovalGate.deploy()` / `ApprovalGate.verify()` 在**每次调用时**：

1. 从批准存储读取历史批准（它只是“声明”，不是放行依据）；
2. 检查当前发布策略规则仍生效（`PublishPolicy`，可经 `FilePolicyProvider`
   在线刷新）；
3. 用全新的 `Updater` 重新刷新元数据并走完整委托校验，得到**本次**的
   `TargetFile` 与委托链；
4. 比对批准摘要与当前签名元数据（同字节、同路径）；
5. 对即将交付的真实文件重新哈希：优先校验发布端移交的 pending 文件；
   若缺失/被替换，则通过 python-tuf 重新下载并校验到本次的暂存区；
6. 全部通过后原子落盘到部署目标，并返回 `DeploymentOutcome`，其中
   `approval_reused` 与 `report.reuse_explanation` 明确说明批准能否复用。

因此：**只比对目标名、只看历史批准、只看磁盘文件都不足以放行**。

## 运行演示

```bash
# 在仓库根目录、使用准备好的虚拟环境
.venv/bin/python examples/approval_workflow/demo.py
# 或使用仓库根目录的可执行入口（等价于上面的命令）
.venv/bin/python approval_demo
# 可选：保留运行目录到指定位置（内含仓库、缓存、交付物、approvals.json、demo-report.json）
.venv/bin/python examples/approval_workflow/demo.py --workdir /tmp/approval-demo
```

演示使用 `tuf.ngclient.dir_fetcher.DirectoryFetcher` 直接读取磁盘上的两个签名
发布版本，不绑定端口、不访问网络；换成 `Urllib3Fetcher` + HTTP base URL 时
`ApprovalGate` 与 `NgclientTufSource` 代码不变。脚本有 40 项断言，全部通过时
退出码为 0，任一失败退出码为 1。

## 演示的三个规定场景（两个受信任发布版本）

`release_repo.py` 用同一可信 root 密钥签名两个发布版本：v1 把 `app/*.bin`
委托给角色 `builder-a`；v2 改为委托新角色 `builder-b`（新密钥）。

| 场景 | 状态变化 | 本次重新验证结果 | 接口结论 |
| --- | --- | --- | --- |
| 委托角色变了、内容没变 | v1 `builder-a` → v2 `builder-b`；`app/stable.bin` 字节相同 | 新委托链签名/版本/路径约束全部通过，摘要一致 | `delivered`，`approval_reused=True`，`delegation_changed=True`，报告记录链变化与复用理由 |
| 同名目标内容改变 | `app/versioned.bin` v1 摘要 `f50671…` → v2 摘要 `77a380…` | 当前签名元数据摘要 ≠ 批准摘要 | 拒绝 `target_identity_changed`，不交付；需对新摘要重新签发批准后才放行 |
| 批准后缓存被替换/清理 | pending 缓存被改写为 `TAMPERED_BYTES`，或文件被删除 | 本次重哈希与当前/批准摘要不符 | 严格模式拒绝 `pending_bytes_mismatch` / `pending_file_missing`，恶意文件不进交付目录；允许重下载时经 TUF 重新取真字节并恢复交付（`recovered_by_redownload=True`） |

另外演示：

- **重试语义**：传输失败两次后第三次成功 → 作业记录 `失败/失败/成功`，仅在
  校验通过后到达 `DELIVERED`；持续失败 → `download_failed` 且永不成功；重试
  返回污染字节 → 哈希校验硬拒绝 `verified_bytes_mismatch`，不重试、不交付。
- **普通免审批更新**：`app/auto/agent.conf` 命中 `requires_approval=False`
  规则，`classify_target()` 路由到 `existing_updater`，直接用现有
  `Updater.get_targetinfo()` + `download_target()` 交付。

## 交付端接口速览

```python
from tuf.approval import (
    ApprovalGate, JsonApprovalRegistry, FilePolicyProvider,
    NgclientTufSource, TargetFingerprint, build_trust_evidence,
)
from tuf.ngclient import Updater, DirectoryFetcher, UpdaterConfig

# 批准服务侧（可独立为 HTTP/RPC 服务；交付端只依赖 ApprovalStore.get）
registry = JsonApprovalRegistry("/srv/approval/approvals.json")
# 发布端下载后用 build_trust_evidence(updater, path, targetinfo) 生成信任视图，
# 批准服务凭 DiscoveryReceipt 调 registry.issue_for_receipt(receipt, rule, approver=...)

# 交付端：每次部署都构造/复用 gate（source 每次校验都会新建 Updater 刷新元数据）
source = NgclientTufSource(
    metadata_base_url="https://release.example.com/metadata/",
    target_base_url="https://release.example.com/targets/",
    bootstrap_root=trusted_root_bytes,          # 固定的 root 信任锚
    fetcher=Urllib3Fetcher(),                    # 本地演示用 DirectoryFetcher
    config=UpdaterConfig(prefix_targets_with_hash=False),
)
gate = ApprovalGate(
    source,
    registry,                                   # ApprovalStore
    FilePolicyProvider("/srv/approval/policy.json"),  # 规则可在线刷新
    delivery_dir="/srv/deploy/current",
    pending_dir="/srv/publisher/pending",       # 发布端移交文件目录
)

outcome = gate.deploy("apr_xxxx", destination="/srv/deploy/app/stable.bin")
if outcome.delivered:
    print(outcome.delivered_path, outcome.approval_reused,
          outcome.report.reuse_explanation)
else:
    # outcome.report.rejection_code / .reason / .checks 可直接驱动告警与审计
    raise SystemExit(outcome.report.summary())
```

只需要校验、不写部署目录时调用 `gate.verify(approval_id, ...)`，返回
`VerificationReport`（含逐项 `CheckResult`、当前/批准摘要、信任视图差异、
重试记录与 JSON 序列化 `to_dict()`）。严格编排可用
`gate.deploy_or_raise(...)`（失败抛 `ApprovalRejectedError`）。

## 拒绝码

| code | 含义 |
| --- | --- |
| `approval_not_found` / `approval_revoked` | 批准记录不存在或已被批准服务撤销 |
| `policy_rule_missing` / `policy_rule_not_approval_required` / `policy_rule_mismatch` | 当前发布规则不再覆盖该路径、改为免审批，或规则 id 与批准绑定不一致 |
| `metadata_refresh_failed` / `target_not_found_in_metadata` / `target_path_mismatch` | 本次 TUF 刷新/委托校验失败或目标在当前元数据中不存在/路径变化（fail-closed） |
| `target_identity_changed` | 同路径当前签名摘要与批准摘要不一致（同名内容已变） |
| `pending_file_missing` / `pending_bytes_mismatch` | 待交付文件被清理或被替换，本次哈希不符 |
| `verified_bytes_mismatch` | 下载/暂存字节未通过最终哈希校验（含重试返回污染内容） |
| `download_failed` / `delivery_failed` | 重试耗尽仍未取得已验证字节，或原子落盘失败 |

作业状态机 `DeploymentJob`：`created → loading_approval → checking_policy →
refreshing_metadata → resolving_target → acquiring_bytes → verifying_bytes →
delivering → delivered`；任何校验失败进入 `rejected`/`failed`。`DELIVERED`
是唯一成功终态，下载重试只追加 `DownloadAttempt` 记录，不会把未验证文件
标记为成功。

## 测试

```bash
.venv/bin/python -m pytest -q -o addopts= tests/test_approval_gate.py
```

`tests/test_approval_gate.py` 用内存假源覆盖全部拒绝分支与重试状态机，并用
`release_repo.py` 的双版本真实仓库 + `DirectoryFetcher` 做端到端集成断言。

## 文件

- `tuf/approval.py`：批准记录、策略、注册存储、校验报告、状态机与 `ApprovalGate`。
- `tuf/ngclient/dir_fetcher.py`：本地目录 `FetcherInterface`（演示/测试用）。
- `tuf/ngclient/updater.py`：新增只读 `Updater.trusted_set` 证据入口。
- `tuf/ngclient/_internal/trusted_metadata_set.py`：新增
  `delegation_chain()` 委托链取证。
- `examples/approval_workflow/release_repo.py`：两个受信任发布版本的本地仓库构造器。
- `examples/approval_workflow/demo.py`：本说明对应的可执行演示（40 项断言）。
- `tests/test_approval_gate.py`：单元 + 集成测试。
