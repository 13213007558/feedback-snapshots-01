# SSH 公钥轮换双材料核对演示

本目录是 `SSHKey::Rotation` 轮换平台层的端到端演示与验收脚本，基于仓库内的
`sshkey` gem 解析/导出能力。全部密钥均为运行时临时生成的测试钥，私钥只在
进程内存中短暂使用，不写入仓库、报告或磁盘。

## 运行

```sh
# 仓库根目录（Ruby 3.3，与 .feedback/ruby-env.sh 一致）
/opt/homebrew/opt/ruby@3.3/bin/ruby demo/rotation_demo.rb

# 或使用任务自带的环境包装
sh .feedback/ruby-env.sh ruby demo/rotation_demo.rb
```

脚本退出码为 `0` 当且仅当全部验收检查通过。运行需要 `ssh-keygen`（macOS 自带）
作为独立指纹 oracle；缺失时该比对会标记为跳过，SSHKey 自身的复算仍是强制检查。

## 演示剧情（固定时钟，起点 2026-12-04T09:00:00Z，并行窗口 3600 秒）

| 时刻 | 动作 | 期望可读代数集合 |
| --- | --- | --- |
| 09:00 | 临时 K1（ed25519）以 OpenSSH 单行材料登记并批准 → gen1 | `{1}` |
| 09:05 | 同一 K1 以 RFC 4716 SSH2 材料（不同注释）第二次合法登记 → 同一身份 | `{1}` |
| 09:10 | 同钥新注释 → `note_update`；精确重提交 → `duplicate_ignored` | `{1}` |
| 09:20 | 批量导入 3 项：1 份损坏材料解析失败（隔离）、K2（RSA-2048）、K1 私钥材料导出同一身份 | `{1}` |
| 09:30 | 批准不同新公钥 K2 → 真正下一代 gen2，K1 并行窗口至 10:30 | 批准后 `{1,2}` |
| 09:45 | 首次并行窗口核对 | `{1,2}` |
| 09:50 | 临时撤回 gen2 更换 | — |
| 09:55 | 撤回后核对：旧钥 K1 仍生效，gen2 不在集合 | `{1}` |
| 10:00 | 用 K2 的 RFC4716 材料正确重新批准 → 复用 gen2 记录，新窗口至 11:00 | — |
| 10:30 | 重新批准后的并行窗口核对 | `{1,2}` |
| 11:00 | 半开窗口整点到期 | `{2}` |
| 11:05 | 过期后核对 | `{2}` |

## 验收方式

- 从写出的公开材料 `reports/public-materials/deploy-bot-gen1.pub`、
  `deploy-bot-gen2.pub` 重新用 `SSHKey::Rotation::Material.parse` 导出身份，
  与批准记录的 `key_id`（`SHA256:` 指纹）和轮换代数逐代比对。
- 用系统 `ssh-keygen -lf` 对同一批 `.pub` 文件做独立指纹核对。
- 校验报告 JSON/Markdown 与 `reports/` 全目录不含任何私钥标记。

## 产物（仅公开材料）

- `reports/rotation-demo-report.md` / `reports/rotation-demo-report.json`：
  身份-代数比对、7 个固定时钟点集合、批量结果、完整事件时间线、批准记录与验收明细。
- `reports/public-materials/deploy-bot-gen{1,2}.pub`：规范 OpenSSH 公钥。
- `reports/demo-run.log`：一次规范运行的控制台 transcript。

## 库 API 速览

```ruby
require "sshkey/rotation"

clock = SSHKey::Rotation::FixedClock.new(Time.utc(2026, 12, 4, 9, 0, 0))
tool  = SSHKey::Rotation::ApprovalTool.new(clock: clock, parallel_window_seconds: 3600)

submission = tool.submit("deploy-bot@platform", material_text, source: "registration/line")
tool.approve(submission)                 # 首代 gen1
tool.submit(principal, rfc4716_text) ...  # 同身份重提交：不新建记录、不增代数
tool.approve(tool.submit(principal, new_key_text))  # 不同身份 → gen2 + 并行窗口
tool.withdraw(principal, generation: 2, reason: "hold")
tool.approve(tool.submit(principal, k2_ssh2_text))  # 复用 gen2 重新激活
tool.accepted_key_ids(principal, at: clock.now)      # 固定时钟下的可读集合
```

单元/集成测试见 `test/rotation_registry_test.rb`（`rake test` 会一并运行）。
