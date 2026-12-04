# SSH 公钥轮换中的双材料核对演示报告

- 任务编号：`FB-20261205-WORK-57214`
- 报告生成时间（运行机时钟）：2026-12-04T16:31:52Z
- 管理主体：`deploy-bot@platform`
- 固定时钟起点：`2026-12-04T09:00:00Z`；并行窗口：3600 秒

## 验收结论

✅ 验收通过（ACCEPTANCE PASSED）

全部时钟核对与身份/代数比对通过。

## 公钥实际身份与轮换代数

| 角色 | 记录代数 | 算法 | 位数 | 真实导出身份（SHA-256 指纹） | 公开材料文件 |
| --- | --- | --- | --- | --- | --- |
| 旧钥 / 第一代（两种材料登记同一身份） | gen 1 | `ssh-ed25519` | 256 | `SHA256:9g6CvgjsG9y63VycINk2lpfrDc47qwIIcNp6GVozwPs` | `reports/public-materials/deploy-bot-gen1.pub` |
| 新钥 / 第二代（真正轮换） | gen 2 | `ssh-rsa` | 2048 | `SHA256:jZpbd0lmX2IqKBpiTW8SidCu2yfnJoJxx4Qbma8lJoQ` | `reports/public-materials/deploy-bot-gen2.pub` |

代数绑定以从登记材料实际导出的 SSH wire blob 指纹为准；同一公钥的不同材料格式与注释不改变身份、不增加代数。

## 固定时钟可读公钥集合核对

| 时刻 (UTC) | 场景 | 期望代数 | 实际代数 | 结果 | 可读公钥身份 |
| --- | --- | --- | --- | --- | --- |
| `2026-12-04T09:00:00Z` | 首代批准后 | gen1 | gen1 | ✅ | SHA256:9g6CvgjsG9y63Vyc… |
| `2026-12-04T09:20:00Z` | 批量失败后、K2 批准前 | gen1 | gen1 | ✅ | SHA256:9g6CvgjsG9y63Vyc… |
| `2026-12-04T09:45:00Z` | 首次并行窗口内（09:45） | gen1,gen2 | gen1,gen2 | ✅ | SHA256:9g6CvgjsG9y63Vyc…<br>SHA256:jZpbd0lmX2IqKBpi… |
| `2026-12-04T09:55:00Z` | 撤回更换后（09:55）旧钥仍生效 | gen1 | gen1 | ✅ | SHA256:9g6CvgjsG9y63Vyc… |
| `2026-12-04T10:30:00Z` | 重新批准后的并行窗口内（10:30） | gen1,gen2 | gen1,gen2 | ✅ | SHA256:9g6CvgjsG9y63Vyc…<br>SHA256:jZpbd0lmX2IqKBpi… |
| `2026-12-04T11:00:00Z` | 并行窗口整点到期（11:00，半开区间） | gen2 | gen2 | ✅ | SHA256:jZpbd0lmX2IqKBpi… |
| `2026-12-04T11:05:00Z` | 并行期过期后（11:05） | gen2 | gen2 | ✅ | SHA256:jZpbd0lmX2IqKBpi… |

## 批量登记材料导入（含一次局部失败）

合计 3 项：成功解析 2，解析失败 1。

| 标签 | 提交 ID | 格式 | 状态 | 分类 | 绑定身份 | 失败原因 |
| --- | --- | --- | --- | --- | --- | --- |
| corrupted-openssh-line | `SUB-005` | openssh_line | parse_failed | — | - | validation error |
| new-key-k2-openssh | `SUB-006` | openssh_line | approved | new_rotation | SHA256:jZpbd0lmX2IqKBpi… | — |
| old-k1-private-material-export | `SUB-007` | private_key | approved | material_resubmission | SHA256:9g6CvgjsG9y63Vyc… | — |

## 审批与轮换时间线

| # | 时刻 (UTC) | 事件 | 主体 | 代数 | 关键明细 |
| --- | --- | --- | --- | --- | --- |
| 1 | `2026-12-04T09:00:00Z` | `material_received` | deploy-bot@platform | — | submission_id=SUB-001；format=openssh_line；classification=first_registration |
| 2 | `2026-12-04T09:00:00Z` | `first_key_approved` | deploy-bot@platform | 1 | submission_id=SUB-001 |
| 3 | `2026-12-04T09:05:00Z` | `material_received` | deploy-bot@platform | 1 | submission_id=SUB-002；format=rfc4716_public；classification=material_resubmission |
| 4 | `2026-12-04T09:05:00Z` | `resubmission_linked` | deploy-bot@platform | 1 | submission_id=SUB-002；format=rfc4716_public；source=registration/rfc4716-b |
| 5 | `2026-12-04T09:10:00Z` | `material_received` | deploy-bot@platform | 1 | submission_id=SUB-003；format=openssh_line；classification=note_update |
| 6 | `2026-12-04T09:10:00Z` | `note_updated` | deploy-bot@platform | 1 | submission_id=SUB-003；from=deploy-bot@old-2026；to=deploy-bot@prod-primary |
| 7 | `2026-12-04T09:10:00Z` | `material_received` | deploy-bot@platform | 1 | submission_id=SUB-004；format=openssh_line；classification=duplicate_submission |
| 8 | `2026-12-04T09:10:00Z` | `duplicate_ignored` | deploy-bot@platform | 1 | submission_id=SUB-004 |
| 9 | `2026-12-04T09:20:00Z` | `material_parse_failed` | deploy-bot@platform | — | submission_id=SUB-005；format=openssh_line；reason=validation error |
| 10 | `2026-12-04T09:20:00Z` | `material_received` | deploy-bot@platform | — | submission_id=SUB-006；format=openssh_line；classification=new_rotation |
| 11 | `2026-12-04T09:20:00Z` | `material_received` | deploy-bot@platform | 1 | submission_id=SUB-007；format=private_key；classification=material_resubmission |
| 12 | `2026-12-04T09:20:00Z` | `resubmission_linked` | deploy-bot@platform | 1 | submission_id=SUB-007；format=private_key；source=batch-0920/old-k1-private-material-export |
| 13 | `2026-12-04T09:30:00Z` | `rotation_approved` | deploy-bot@platform | 2 | submission_id=SUB-006；from_generation=1；from_key_id=SHA256:9g6CvgjsG9y63VycINk2lpfrDc47qwIIcNp6GVozwPs；parallel_window_seconds=3600；overlap_expires_at=2026-12-04T10:30:00Z |
| 14 | `2026-12-04T09:50:00Z` | `rotation_withdrawn` | deploy-bot@platform | 2 | reason=临时撤回更换：变更冻结，等待复核；restored_current_generation=1 |
| 15 | `2026-12-04T10:00:00Z` | `material_received` | deploy-bot@platform | 2 | submission_id=SUB-008；format=rfc4716_public；classification=reactivation |
| 16 | `2026-12-04T10:00:00Z` | `rotation_reapproved` | deploy-bot@platform | 2 | submission_id=SUB-008；restored_previous_generation=1；parallel_window_seconds=3600；overlap_expires_at=2026-12-04T11:00:00Z |

## 批准记录（每个公钥身份唯一一条）

### gen 1 — `SHA256:9g6CvgjsG9y63VycINk2lpfrDc47qwIIcNp6GVozwPs`

- 算法/位数：`ssh-ed25519` / 256
- 状态：`overlapping`；备注：deploy-bot@prod-primary
- 批准时间：`2026-12-04T09:00:00Z`
- 并行窗口截止：`2026-12-04T11:00:00Z`
- 轮换自：`无（首代）`
- 规范公钥：`ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0G6AiEHJqusZyaf+h9Yz0WLmWcAsgw/3q6KNKvUSZS`
- 登记材料来源（4）：
  - `openssh_line` source=`registration/openssh-line-a` comment="deploy-bot@old-2026" at `2026-12-04T09:00:00Z`
  - `rfc4716_public` source=`registration/rfc4716-b` comment="deploy-bot@rfc4716-material-b" at `2026-12-04T09:05:00Z`
  - `openssh_line` source=`registration/note-update-c` comment="deploy-bot@prod-primary" at `2026-12-04T09:10:00Z`
  - `private_key` source=`batch-0920/old-k1-private-material-export` comment="deploy-bot@old-2026" at `2026-12-04T09:20:00Z`

### gen 2 — `SHA256:jZpbd0lmX2IqKBpiTW8SidCu2yfnJoJxx4Qbma8lJoQ`

- 算法/位数：`ssh-rsa` / 2048
- 状态：`current`；备注：deploy-bot@new-2026
- 批准时间：`2026-12-04T09:30:00Z`
- 并行窗口截止：`—（当前代或已撤回）`
- 轮换自：`SHA256:9g6CvgjsG9y63VycINk2lpfrDc47qwIIcNp6GVozwPs`
- 规范公钥：`ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCL5ZypikOeJpXZIJqE+7+Sr/iDpvriMLrFXfTyhloVbAqvaV2lmlUoOnlJiNHixPg+pLxorrzCiZxgHbLgD/I/Ox2VIo5oxQd9L74k51otHuCayxQDYCkRP70jLrovufCE21UVSwsAaLJmMpPtkNMlCk65T+Fbkbfl1k51wQF3kox4ubpv0i7mkSyXp33k4UhmrDFkKujKtpxIy/EuzaZhpNRetdLSTQ9MmOkzm7lLp77AeXEVKF5DUXTDr/U833k4aEFIe/OfvYXCSnzn2GMll80p7QZYlloI3ZQTGYs0qPTccgf/TzI/WYEJeTeK328+rPs7xy9RRHd7dprnnfJP`
- 登记材料来源（2）：
  - `openssh_line` source=`batch-0920/new-key-k2-openssh` comment="deploy-bot@new-2026" at `2026-12-04T09:30:00Z`
  - `rfc4716_public` source=`registration/k2-rfc4716-reapprove` comment="deploy-bot@new-2026-rfc4716-reapproval" at `2026-12-04T10:00:00Z`

## 验收比对明细

| 检查 | 期望 | 实际 | 结果 |
| --- | --- | --- | --- |
| 同一公钥的两种合法登记（OpenSSH 行 + RFC4716）绑定同一身份 | SHA256:9g6CvgjsG9y63VycINk2lpfrDc47qwIIcNp6GVozwPs, SHA256:9g6CvgjsG9y63VycINk2lpfrDc47qwIIcNp6GVozwPs | SHA256:9g6CvgjsG9y63VycINk2lpfrDc47qwIIcNp6GVozwPs, SHA256:9g6CvgjsG9y63VycINk2lpfrDc47qwIIcNp6GVozwPs | ✅ 通过 |
| 更新备注只改 note、不新增记录/代数 | note: deploy-bot@prod-primary, records: 1, generation: 1 | note: deploy-bot@prod-primary, records: 1, generation: 1 | ✅ 通过 |
| 批量导入计数：1 失败 / 2 成功，失败不影响已批准旧钥 | total: 3, parsed: 2, parse_failed: 1 | total: 3, parsed: 2, parse_failed: 1 | ✅ 通过 |
| 真正的新公钥推进代数到 gen2 并绑定 K1→K2 身份 | generation: 2, from: SHA256:9g6CvgjsG9y63VycINk2lpfrDc47qwIIcNp6GVozwPs, to: SHA256:jZpbd0lmX2IqKBpiTW8SidCu2yfnJoJxx4Qbma8lJoQ | generation: 2, from: SHA256:9g6CvgjsG9y63VycINk2lpfrDc47qwIIcNp6GVozwPs, to: SHA256:jZpbd0lmX2IqKBpiTW8SidCu2yfnJoJxx4Qbma8lJoQ | ✅ 通过 |
| 撤回更换不破坏仍在生效的旧钥 K1 | SHA256:9g6CvgjsG9y63VycINk2lpfrDc47qwIIcNp6GVozwPs | SHA256:9g6CvgjsG9y63VycINk2lpfrDc47qwIIcNp6GVozwPs | ✅ 通过 |
| 撤回后正确批准：同一 gen2 记录重新激活，无副本、无 gen3 | records: 2, generations: 1, 2, current: 2, state: current | records: 2, generations: 1, 2, current: 2, state: current | ✅ 通过 |
| gen1 记录身份 == 从 .pub 材料经 SSHKey 重新导出的身份 | SHA256:9g6CvgjsG9y63VycINk2lpfrDc47qwIIcNp6GVozwPs | SHA256:9g6CvgjsG9y63VycINk2lpfrDc47qwIIcNp6GVozwPs | ✅ 通过 |
| gen1 SSHKey 指纹复算一致 | SHA256:9g6CvgjsG9y63VycINk2lpfrDc47qwIIcNp6GVozwPs | SHA256:9g6CvgjsG9y63VycINk2lpfrDc47qwIIcNp6GVozwPs | ✅ 通过 |
| gen1 独立 oracle `ssh-keygen -lf` 指纹一致 | SHA256:9g6CvgjsG9y63VycINk2lpfrDc47qwIIcNp6GVozwPs | SHA256:9g6CvgjsG9y63VycINk2lpfrDc47qwIIcNp6GVozwPs | ✅ 通过 |
| gen2 记录身份 == 从 .pub 材料经 SSHKey 重新导出的身份 | SHA256:jZpbd0lmX2IqKBpiTW8SidCu2yfnJoJxx4Qbma8lJoQ | SHA256:jZpbd0lmX2IqKBpiTW8SidCu2yfnJoJxx4Qbma8lJoQ | ✅ 通过 |
| gen2 SSHKey 指纹复算一致 | SHA256:jZpbd0lmX2IqKBpiTW8SidCu2yfnJoJxx4Qbma8lJoQ | SHA256:jZpbd0lmX2IqKBpiTW8SidCu2yfnJoJxx4Qbma8lJoQ | ✅ 通过 |
| gen2 独立 oracle `ssh-keygen -lf` 指纹一致 | SHA256:jZpbd0lmX2IqKBpiTW8SidCu2yfnJoJxx4Qbma8lJoQ | SHA256:jZpbd0lmX2IqKBpiTW8SidCu2yfnJoJxx4Qbma8lJoQ | ✅ 通过 |
| 三类区分与审批交错事件齐全（重提交/备注/下一代/失败/批准/撤回/再批准） | duplicate_ignored, first_key_approved, material_parse_failed, material_received, note_updated, resubmission_linked, rotation_approved, rotation_reapproved, rotation_withdrawn | duplicate_ignored, first_key_approved, material_parse_failed, material_received, note_updated, resubmission_linked, rotation_approved, rotation_reapproved, rotation_withdrawn | ✅ 通过 |
| 固定时钟矩阵 7 个核对点全部符合期望集合 | 7/7 matched | 7/7 matched | ✅ 通过 |
| 报告只留公开材料（无私钥 PEM 标记与 OpenSSH 私钥魔数） | clean | clean | ✅ 通过 |

## 公开材料与隐私边界

- 报告仅包含公钥、指纹、注释/备注与工作流记录：是
- 报告序列化文本私钥标记扫描：clean（JSON 与 Markdown 均未检出私钥材料）
- 临时测试私钥处理：临时测试私钥仅在演示进程内存中短暂持有，未写入仓库、报告或磁盘，进程退出即消失

---

本报告由 `demo/rotation_demo.rb` 基于 `SSHKey::Rotation` 生成；全部密钥均为运行时临时生成的测试钥，报告仅含公开材料（公钥与指纹）。
