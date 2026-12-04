# SSH 登记材料格式识别与公钥身份边界诊断报告

- 工单编号：`FB-20261205-WORK-57215`（题目：SSH 材料导入失败时的证据边界）
- 生成时间（UTC）：2026-12-04T16:33:11Z
- 诊断对象：仓库内 `SSHKey` gem 4.0.0（源码快照 `405645d`），Ruby 3.3.12 (ruby)
- 独立复核工具：`OpenSSH_10.2p1, LibreSSL 3.3.6`；`OpenSSL 4.1.0 23 Oct 2026 (Library: OpenSSL 4.1.0 23 Oct 2026)`
- 测试钥：本次运行用 `ssh-keygen` 临时生成的 Ed25519 钥；私钥仅存于 `$TMPDIR` 临时目录，运行结束清理；`diagnostics/out/public-evidence/` 只含公开信息
- 工单上唯一的格式信息（人工填写，不参与判定）：OpenSSH/ED25519（工单人工填写的格式名，未经过解析校验）

## 一、结论摘要

1. **SSHKey 实际识别的格式**：从材料本体解析得到的规范类型是 `ssh-ed25519`（Ed25519，256 位），而不是工单上人工填写的格式名。人工格式名、文件名、PEM banner 都只是外层线索，不能作为格式确认依据。
2. **两种正常表示归到同一身份**：同一把临时钥的 OpenSSH 单行公开材料（注释为 `ticket-57215-intake@example`）、更换注释后的公开行（`ticket-57215-resubmitted-by-operator`）、以及 PEM SPKI 公钥容器，分别走两条现有解析入口，得到同一 SHA256 身份 `SHA256:Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg`；该值与 `ssh-keygen -lf` 对公开行的输出、`ssh-keygen -y` 从容器导出的公钥、OpenSSL 读取 PEM 的公钥字节全部一致，并命中已有登记 `REG-2026-57215-001`。
3. **注释不构成身份**：注释是 OpenSSH 公开行第三段自由文本；更换注释后 base64 线格式 blob 逐字节相同，指纹与登记匹配不变。
4. **截短对照停在容器/格式线索层**：截短公开行仍能定位 `ssh-ed25519` 类型令牌，但严格线格式解包失败（`byte array too short`），`valid_ssh_public_key?` 为 `false`；截短 OpenSSH 容器仍可看到 `-----BEGIN OPENSSH PRIVATE KEY-----`、`openssh-key-v1\0` magic、`none/none` 与内嵌类型令牌，但 `SSHKey.new` 抛出 `malformed OpenSSH private key`。这些状态**没有**经 SSHKey 完成解析、**没有**经独立工具导出可核对公钥，因此**不具备**可比对登记的身份。
5. **指纹串陷阱**：对截短公开行直接调用 `SSHKey.sha256_fingerprint` 仍会返回 `8MY1TU1pTQDXPMiqJXeI9kzyRSdrFa3eOHXvDERG4LU` 这样的指纹形态字符串（对残缺 base64 解码字节求摘要），它与真实身份 `Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg` 不同。诊断以严格结构校验通过 + 真正导出公钥的独立复核为身份门槛，不以“有指纹输出”为准。

## 二、阶段模型：格式识别 → 可核对公钥身份 → 登记比对

| 阶段 | 取得的东西 | SSHKey 现有入口（本仓库实际代码） | 通过判据 |
| --- | --- | --- | --- |
| L0 外层元信息 | 人工格式名、文件名、PEM/容器 banner | 工单字段；`PRIVATE_KEY_PATTERN` 仅做路由（`lib/sshkey.rb:64`） | 只能作为待核线索 |
| L1 格式令牌识别 | 材料中真实的 SSH 类型（如 `ssh-ed25519`）或容器族 | `SSHKey.parse_ssh_public_key` 在空格分段中定位 `SSH_TYPES` 键（`lib/sshkey.rb:323`）；`OpenSSHPrivateKey.openssh_private_key?` 看 BEGIN 标记（`lib/sshkey/openssh_private_key.rb:37`） | 找到受支持类型令牌 / 容器标记 |
| L2 严格结构解析 | 完整、自洽的线格式字段或可重建的密钥对象 | `unpacked_byte_array` 做严格 base64 往返与 RFC4251 分段（`lib/sshkey.rb:247`）；容器 `decode` 校验 magic、checkint 并重建密钥（`lib/sshkey/openssh_private_key.rb:42`）；PEM 走 `OpenSSL::PKey.read`（`lib/sshkey.rb:542`） | 全部段长度闭合 / 密钥对象成功加载 |
| L3 可核对公钥身份 | 规范化 SSH wire blob 与指纹 | `SSHKey#public_key_blob` 规范化重编码（`lib/sshkey.rb:564`）；`sha256_fingerprint`（`lib/sshkey.rb:81`）；并用 `ssh-keygen -lf/-y`、`openssl pkey` 独立复核真正导出的公钥 | 库内两入口指纹一致且外部工具一致 |
| L4 与已有登记比对 | 登记记录命中/不命中 | 以 L3 的规范 `SHA256` 指纹（或 blob 摘要）匹配 `06_existing_registry.json` | 指纹精确匹配登记记录；注释、格式名字段不参与 |

关键边界：**L1 成功只说明“认出了格式线索”；L2+L3 成功才说明“拿到了可以核对的公钥身份”；L3 完成后才进入 L4 登记比对。**

## 三、逐标本实测结果

| 编号 | 材料 / 证据文件 | 入口 | SSHKey 实际识别 | 到达阶段 | 指纹或报错 | 外部复核 | 登记比对 | 裁定 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| S1 | 正常表示①：OpenSSH 单行公开材料（原始注释）<br>`01_primary_openssh_line_comment_original.pub` | A | `ssh-ed25519` | L2/L3 通过 | `Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg` | `Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg` | REG-2026-57215-001 | **身份确认** |
| S2 | 正常表示②：同一公开行、注释被更换<br>`02_primary_openssh_line_comment_swapped.pub` | A | `ssh-ed25519` | L2/L3 通过 | `Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg` | `Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg` | REG-2026-57215-001 | **身份确认** |
| S3 | 正常表示③：PEM SPKI 公钥容器（公开材料）<br>`03_primary_pem_public_spki.pem` | B | `ssh-ed25519` | L2/L3 通过 | `Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg` | ssh-keygen 本机版本不读取 Ed25519 SPKI PEM；改由 OpenSSL 读取 + 公钥字节比对 | REG-2026-57215-001 | **身份确认** |
| S4 | 正常表示④：OpenSSH 私钥容器（临时、仅本机；入口 B 容器分支）<br>`(临时目录，不附工单)` | B | `ssh-ed25519` | L2/L3 通过 | `Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg` | `Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg` | REG-2026-57215-001 | **身份确认** |
| S5 | 未完整复制对照①：截短 OpenSSH 公开行<br>`04_truncated_openssh_line.pub` | A | `ssh-ed25519` | L1_type_token→L2_wire_structure | SSHKey::PublicKeyError: byte array too short | 拒绝(exit=255) | 不可比对 | **仅线索/未确认** |
| S6 | 未完整复制对照②：截短 OpenSSH 容器副本<br>`(临时目录，线索摘要入报告)` | B | `-----BEGIN OPENSSH PRIVATE KEY-----` | L2_container_load | SSHKey::PrivateKeyError: malformed OpenSSH private key | 拒绝(exit=255) | 不可比对 | **仅线索/未确认** |
| S7 | 未完整复制对照③：截短 PEM 公钥<br>`05_truncated_pem_public.pem` | B | `-----BEGIN PUBLIC KEY-----` | L2_container_load | SSHKey::PrivateKeyError: could not read private key: Could not parse PKey | 拒绝(exit=255) | 不可比对 | **仅线索/未确认** |
| S8 | 阴性对照：另一把临时钥的公开行<br>`(临时目录)` | A | `ssh-ed25519` | L2/L3 通过 | `eC0Vv/IFe7R7uPt3K0cNGyjUHieUpDgpWCSjep966s8` | `eC0Vv/IFe7R7uPt3K0cNGyjUHieUpDgpWCSjep966s8` | REG-2026-OTHER-002 | **身份确认** |

注：入口 A = 类级公开文本解析；入口 B = `SSHKey.new` 容器加载。S4 的 OpenSSH 私钥容器是 `ssh-keygen` 默认产物，仅在本机临时目录用于走通入口 B 的容器分支与 `ssh-keygen -y` 交叉验证，不复制进工单证据包。

## 四、两种正常表示归并为同一身份的证据

本次临时主钥的规范身份，在库内两条解析入口的四种表示与系统工具复核路径上完全一致：

| 路径 | 实际调用 | 识别类型 | SHA256 指纹 |
| --- | --- | --- | --- |
| 入口 A · 原始注释公开行 S1 | `SSHKey.sha256_fingerprint(01…pub)` | `ssh-ed25519` | `Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg` |
| 入口 A · 换注释公开行 S2 | `SSHKey.sha256_fingerprint(02…pub)` | `ssh-ed25519` | `Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg` |
| 入口 B · PEM 公钥容器 S3 | `SSHKey.new(03…pem).sha256_fingerprint` | `ssh-ed25519` | `Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg` |
| 入口 B · OpenSSH 容器 S4 | `SSHKey.new(临时容器).sha256_fingerprint` | `ssh-ed25519` | `Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg` |
| 系统工具 · 公开行 | `ssh-keygen -lf 01…pub` | ED25519 | `Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg` |
| 系统工具 · 从容器导出 | `ssh-keygen -y -f 临时容器` | `ssh-ed25519` | 导出 blob 与库内 blob 逐字节相同 |
| 系统工具 · PEM | `openssl pkey -pubin -in 03…pem -text` | ED25519 Public-Key | PEM DER 末 32 字节 == SSH blob 末 32 字节 |

规范 wire blob（base64）：`AAAAC3NzaC1lZDI1NTE5AAAAIO1U3BNHxiviR74XJyvhenuXIr/F9Y2bCwmFAktOfm6p`
blob 的 SHA256：`5ec928e49a99b0c0b5486be7028ea83cc855d7266e283b8387da9c96264e6218`

`ssh-keygen -lf` 原始输出：

```text
256 SHA256:Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg ticket-57215-intake@example (ED25519)
256 SHA256:Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg ticket-57215-resubmitted-by-operator (ED25519)
```

`ssh-keygen -y` 从临时容器导出的公开行与 S1 材料逐字符一致（仅注释本就相同），证明入口 B 读到的容器与入口 A 的公开材料是同一把钥。

## 五、注释替换实验

- 原行注释：`ticket-57215-intake@example`
- 更换后注释：`ticket-57215-resubmitted-by-operator`
- 两份行的类型段与 base64 段完全相同：`是（parse_ssh_public_key 只取 [类型, base64] 两段）`
- 指纹：原行 `Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg`；换注释行 `Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg`；`ssh-keygen -lf` 对换注释行输出 `Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg`
- 登记匹配：两份材料都命中 `REG-2026-57215-001`。结论：**备注/注释变化属于同一公钥身份的重提交，不是新钥，也不应创建第二条批准记录。**

## 六、截短对照：哪种状态只能看见容器中的线索

### 6.1 截短 OpenSSH 容器副本（S6，核心对照）

构造方式：取 `ssh-keygen` 生成的完整 OpenSSH 容器文本（419 字节），只保留 `-----BEGIN OPENSSH PRIVATE KEY-----` 行与前两行 base64（残片文本 178 字节，解码前缀 105 字节），丢弃 `-----END OPENSSH PRIVATE KEY-----` 与后续内容，模拟工单中未完整复制的材料。

残片中仍能识别的容器线索（诊断脚本用只读读取器提取，**仅为线索，不是 SSHKey 判定**）：

| 线索 | 值 |
| --- | --- |
| PEM banner | `true`（`-----BEGIN OPENSSH PRIVATE KEY-----`） |
| 结束标记 | `false`（缺失） |
| 容器 magic | `"openssh-key-v1\x00"`，magic_ok=true |
| ciphername / kdfname | `none` / `none`（均为 none） |
| 密钥数量 | 1 |
| 内嵌公钥 blob 长度 | 51 |
| 内嵌类型令牌 | `ssh-ed25519` |
| 内嵌候选公钥（ carving ） | `ed54dc1347c62be247be17272be17a7b9722bfc5f58d9b0b0985024b4e7e6ea9`（残片前缀恰好包含完整 32 字节；与临时钥一致，但属离线 carving 线索） |

现有解析入口的真实结果：

```text
SSHKey.new(残片) / SSHKey.sha256_fingerprint(残片) -> SSHKey::PrivateKeyError: malformed OpenSSH private key
ssh-keygen -y -f 残片 -> exit=255 stderr: Load key "$TMPDIR/sshkey-registration-diag/<run>/contrast/truncated_openssh_container.fragment": invalid format
```

**裁定：这就是“只能看见容器中的线索、还不足以确认身份”的状态。** banner 与 magic 只能说明“这看起来是一个 OpenSSH 私钥容器”，残片缺少 END 标记与完整私有段，`OpenSSHPrivateKey.decode` 在结构闭合检查前即失败；SSHKey 没有返回密钥对象、没有导出公钥、没有指纹；`ssh-keygen` 同样拒绝。即使残片前缀里能 carving 出与测试钥相同的公钥字节，那也只是**未经完整解析与独立验证的线索**：工单无法证明复制完整、字节未损坏、且该候选与登记库的对应关系可信。正确处置是退回提交方索取完整材料，而不是按头部格式名或 carving 结果登记。

### 6.2 截短 OpenSSH 公开行（S5）

材料仅保留 `ssh-ed25519 ` 类型段与 base64 前 32 字符（`ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO1U3BNH`）。

- L1 `parse_ssh_public_key`：成功定位类型令牌 `ssh-ed25519`（格式信息仍可识别）。
- L2 `unpacked_byte_array`：`SSHKey::PublicKeyError: byte array too short`。
- `SSHKey.valid_ssh_public_key?` = `false`；`ssh-keygen -lf` 拒绝（exit=255，stderr：`$TMPDIR/sshkey-registration-diag/<run>/verify/04_truncated_openssh_line.pub is not a public key file.`）。
- 未加严格门槛的 `SSHKey.sha256_fingerprint` 输出 `8MY1TU1pTQDXPMiqJXeI9kzyRSdrFa3eOHXvDERG4LU`，与真实身份 `Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg` 不同——证明指纹形态字符串不能作为身份依据。

### 6.3 截短 PEM 公钥（S7）

材料保留 `-----BEGIN PUBLIC KEY-----` banner 与 24 字符 base64 前缀、无 END 标记；`SSHKey.new` 报 `SSHKey::PrivateKeyError: could not read private key: Could not parse PKey`，`ssh-keygen -lf` 同样拒绝。可见线索仅为 PEM 容器族标记，无法确认算法与公钥。

## 七、与已有登记比对

模拟登记库 `public-evidence/06_existing_registry.json`（只含公开字段）：

| 登记号 | 类型 | SHA256 指纹 | 备注 |
| --- | --- | --- | --- |
| `REG-2026-57215-001` | `ssh-ed25519` | `Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg` | `ticket-57215-intake@example` |
| `REG-2026-OTHER-002` | `ssh-ed25519` | `eC0Vv/IFe7R7uPt3K0cNGyjUHieUpDgpWCSjep966s8` | `existing-registry-other@example` |

比对结果：S1–S4 四种正常表示全部精确命中 `REG-2026-57215-001`（即使 S2 注释已换、S3 换成 PEM 容器）；阴性对照 S8 是另一把临时钥，命中 `REG-2026-OTHER-002` 且与主登记互不可匹配，证明比对不是“总是命中”。S5–S7 无经确认的指纹，比对器返回“身份不足”，不产生任何登记结论。

登记流程的操作含义：**只有走到 L3（严格解析 + 真正导出公钥的独立复核）之后，才允许用指纹查登记库**；命中已有记录时按重提交/备注变更处理（本任务中即注释更换），不新建批准记录；未命中且身份已确认时才是新钥登记；停在 L0/L1 的材料退回补全，工单可附本报告与公开证据包作为复核材料。

## 八、工单附件与证据边界

`diagnostics/out/public-evidence/` 内全部为公开信息（公钥行、SPKI PEM 公钥、截短的公开材料、登记库与工单元数据、工具复核日志）。脚本最后扫描证据包，确认不存在任何 `-----BEGIN ... PRIVATE KEY-----` 标记（自检项“公开证据包不含任何私钥 PEM 标记”）。临时私钥与截短容器残片只写在 `$TMPDIR/sshkey-registration-diag-*`，默认运行结束删除；加 `--keep-tmp` 可保留供本机复查，但该目录含私钥，不得随工单上传。

证据包文件：

- `public-evidence/01_primary_openssh_line_comment_original.pub`
- `public-evidence/02_primary_openssh_line_comment_swapped.pub`
- `public-evidence/03_primary_pem_public_spki.pem`
- `public-evidence/04_truncated_openssh_line.pub`
- `public-evidence/05_truncated_pem_public.pem`
- `public-evidence/06_existing_registry.json`
- `public-evidence/07_intake_ticket.json`
- `public-evidence/08_ssh_keygen_and_openssl_verification.txt`
- `public-evidence/09_primary_ssh_line_exported_by_sshkey.pub`

完整结构化结果见 `diagnostics/out/evidence.json`（含每个阶段的真实异常类与消息、全部命令输出与自检结果）。

## 九、本机复现

```sh
# 方式一：仓库提供的 Ruby 3.3 环境（首次先安装依赖）
sh .feedback/ruby-env.sh install
sh diagnostics/run.sh

# 方式二：直接用系统 Ruby（仅依赖仓库 lib/ 与标准库）
ruby diagnostics/ssh_registration_diagnosis.rb

# 诊断真实工单收到的单份公开材料（只读取、不生成密钥）
ruby diagnostics/ssh_registration_diagnosis.rb --probe /path/to/key.pub --label "工单上的格式名"
```

## 十、自检结果（当次运行）

| 检查 | 结果 | 细节 |
| --- | --- | --- |
| 临时主测试钥生成成功 | PASS |  |
| 临时对照钥（另一身份）生成成功 | PASS |  |
| 临时钥指纹与 ssh-keygen -lf 一致（入口 A） | PASS | sshkey=Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg ssh-keygen=Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg |
| S1 命中已有登记 REG-2026-57215-001 | PASS |  |
| 注释更换后 blob 与原行完全相同 | PASS |  |
| 注释更换后指纹不变（入口 A） | PASS |  |
| 注释更换后 ssh-keygen 指纹不变 | PASS |  |
| S2 仍命中同一条登记 | PASS |  |
| PEM 公钥经入口 B(SSHKey.new) 确认同一身份 | PASS |  |
| PEM 公钥可被 OpenSSL 独立读取 | PASS |  |
| PEM 公钥字节与 SSH wire blob 逐字节一致 | PASS |  |
| S3 命中同一条登记 | PASS |  |
| 完整 OpenSSH 容器经入口 B 成功加载 | PASS |  |
| 容器内存储注释被 SSHKey 恢复 | PASS |  |
| 入口 B 导出的 SSH 行 blob 与入口 A 材料一致 | PASS |  |
| ssh-keygen -y 从容器独立导出同一公钥 | PASS |  |
| S4 命中同一条登记 | PASS |  |
| 截短公开行：L1 仍识别类型令牌 ssh-ed25519 | PASS |  |
| 截短公开行：严格结构校验失败且 valid? 为 false | PASS |  |
| 截短公开行：未确认身份、不可比对登记 | PASS |  |
| 截短公开行：ssh-keygen 同样拒绝 | PASS |  |
| 截短公开行的未校验摘要不等于真实身份（指纹陷阱） | PASS | 残缺摘要=8MY1TU1pTQDXPMiqJXeI9kzyRSdrFa3eOHXvDERG4LU 真实=Xsko5JqZsMC1SGvnAo6oPMhV1yZuKDuDh9qcliZOYhg |
| 截短容器：banner 与 openssh-key-v1 magic 等容器线索可识别 | PASS |  |
| 截短容器：入口 B 以 malformed OpenSSH private key 失败 | PASS |  |
| 截短容器：无身份、不可比对登记 | PASS |  |
| 截短容器：ssh-keygen -y 同样拒绝 | PASS |  |
| 截短 PEM：入口 B 加载失败、无身份 | PASS |  |
| 截短 PEM：ssh-keygen 拒绝 | PASS |  |
| 阴性对照钥是不同身份 | PASS |  |
| 阴性对照命中 REG-2026-OTHER-002 而非主登记 | PASS |  |
| 公开证据包不含任何私钥 PEM 标记（工单只附公开信息） | PASS | 文件: 01_primary_openssh_line_comment_original.pub, 02_primary_openssh_line_comment_swapped.pub, 03_primary_pem_public_spki.pem, 04_truncated_openssh_line.pub, 05_truncated_pem_public.pem, 06_existing_registry.json, 07_intake_ticket.json, 08_ssh_keygen_and_openssl_verification.txt, 09_primary_ssh_line_exported_by_sshkey.pub |
| 证据包包含报告所需全部公开文件 | PASS |  |

---
*本报告由 `diagnostics/ssh_registration_diagnosis.rb` 依据当次真实解析结果与外部工具输出生成；所有指纹、异常消息均为实际运行值。*