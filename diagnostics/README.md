# SSH 登记材料本机诊断（工单 FB-20261205-WORK-57215）

针对“支持收到的 SSH 登记材料只有一个人工填写的格式名”这一场景，用临时测试钥在本机复现并分级
诊断 `SSHKey` 对登记材料的真实识别过程，回答三个问题：

1. `SSHKey` 实际识别出的是什么格式（而不是工单上人工填的格式名）；
2. 走到哪一步才具备**可以核对的公钥身份**；
3. 走到哪一步才可以把材料与**已有登记**比对。

诊断只依赖仓库内 `lib/sshkey.rb`、`lib/sshkey/openssh_private_key.rb` 与 Ruby 标准库，
外部复核使用系统 `ssh-keygen` / `openssl`；不需要网络，不读取、不修改 `~/.ssh`。

## 运行

```sh
# 推荐：使用仓库 .feedback 约定的 Ruby 3.3 环境
sh .feedback/ruby-env.sh install      # 首次；.feedback/Gemfile 以 path 方式引用本仓库
sh diagnostics/run.sh

# 或直接用本机 Ruby 3.3（脚本会自行把仓库 lib 加入 LOAD_PATH）
ruby diagnostics/ssh_registration_diagnosis.rb

# 保留 $TMPDIR 下的临时密钥目录供复查（含临时私钥，切勿随工单外传）
ruby diagnostics/ssh_registration_diagnosis.rb --keep-tmp
```

退出码 `0` 表示全部自检通过（当前为 32 项断言）；`1` 表示有断言失败或运行异常。

诊断真实工单收到的单份**公开**材料（只读，不生成密钥）：

```sh
ruby diagnostics/ssh_registration_diagnosis.rb --probe /path/to/key.pub \
  --label "工单上人工填写的格式名"
ruby diagnostics/ssh_registration_diagnosis.rb --probe /path/to/key.pem --json
```

## 演示场景（默认模式）

脚本在 `$TMPDIR/sshkey-registration-diag-*` 下用 `ssh-keygen` 生成一次性 Ed25519 测试钥
（私钥 `0600`，结束默认删除），然后：

- 同一把钥的两种正常表示分别走两条**现有解析入口**：
  - 入口 A：`SSHKey.valid_ssh_public_key?` / `SSHKey.sha256_fingerprint`
    → `SSHKey.parse_ssh_public_key`（定位类型令牌）→ `SSHKey.unpacked_byte_array`（严格线格式解包），
    处理 OpenSSH 单行公开材料 `ssh-ed25519 <base64> [comment]`。
  - 入口 B：`SSHKey.new(material)` → `load_private_key`
    → `OpenSSHPrivateKey.decode`（`-----BEGIN OPENSSH PRIVATE KEY-----` 容器）
    或 `OpenSSL::PKey.read`（`-----BEGIN PUBLIC KEY-----` SPKI PEM），
    再由密钥对象规范化导出 SSH wire blob 与指纹。
- 其中一份公开行更换注释（`ticket-57215-intake@example` → `ticket-57215-resubmitted-by-operator`），
  证明注释不参与身份。
- 构造三份未完整复制的对照：截短公开行、截短 OpenSSH 容器副本、截短 PEM 公钥，
  分级记录仍可识别的格式/容器线索与 `SSHKey` 的真实异常。
- 用 `ssh-keygen -lf` / `ssh-keygen -y` 与 `openssl pkey` 对真正导出的公钥做独立复核，
  并与脚本生成的模拟登记库 `06_existing_registry.json` 做指纹比对；另生成一把阴性对照钥证明匹配不是恒真。

## 阶段模型（证据分级）

| 阶段 | 含义 | 可否用于登记比对 |
| --- | --- | --- |
| L0 | 人工格式名、文件名、PEM/容器 banner 等外层元信息 | 否，仅待核线索 |
| L1 | `parse_ssh_public_key` 找到受支持类型令牌 / 容器标记可识别 | 否，只确认“格式线索” |
| L2 | 严格结构解析通过（RFC4251 分段闭合 / 容器 magic+checkint / PEM 可读） | 否，尚需导出复核 |
| L3 | 规范化 wire blob 与 SHA256 指纹，并经 `ssh-keygen`/`openssl` 独立复核 | **是，具备可核对身份** |
| L4 | 以 L3 指纹（或 blob 摘要）匹配已有登记库 | 命中→重提交/变更；未命中且身份确认→新登记 |

注意一个实测陷阱：对截短公开行直接调用 `SSHKey.sha256_fingerprint` 仍可能返回指纹形态字符串
（类级指纹方法只做 base64 解码就求摘要，不走 `unpacked_byte_array` 严格校验）。
因此诊断以 `valid_ssh_public_key?` / 结构解析 + 外部工具复核为身份门槛，不以“有指纹输出”为准。

## 产物

- `out/ssh-registration-diagnosis-report.md`：中文诊断报告（每次运行按当次实际结果重新生成）。
- `out/evidence.json`：结构化结果——每个标本的阶段、真实异常类与消息、指纹、登记匹配、全部命令输出、自检。
- `out/public-evidence/`：**仅公开信息**的证据包，可随工单附件：
  - `01_*_original_comment.pub`、`02_*_comment_swapped.pub`：两种注释的同一公开行；
  - `03_*_spki.pem`：由 `SSHKey` 从容器导出的 PEM 公钥；
  - `04_truncated_openssh_line.pub`、`05_truncated_pem_public.pem`：截短对照（公开材料）；
  - `06_existing_registry.json`：模拟已有登记（仅类型/指纹/公开行）；
  - `07_intake_ticket.json`：工单记录（含人工填写格式名及其“不可信”标记）；
  - `08_ssh_keygen_and_openssl_verification.txt`：独立工具复核原始记录；
  - `09_*_exported_by_sshkey.pub`：入口 B 导出的规范公开行。

脚本结束前会扫描证据包，确认不存在任何 `-----BEGIN ... PRIVATE KEY-----` 标记。
临时私钥与截短容器残片只在 `$TMPDIR`，默认运行结束删除。

## 与本仓库代码的对应

- 入口 A：`lib/sshkey.rb` 的 `SSHKey.parse_ssh_public_key`（约 323 行）、
  `SSHKey.unpacked_byte_array`（约 247 行）、`SSHKey.sha256_fingerprint`（约 203 行）。
- 入口 B：`SSHKey#initialize`（约 363 行）与 `load_private_key`（约 537 行）、
  `lib/sshkey/openssh_private_key.rb` 的 `OpenSSHPrivateKey.decode`（约 42 行）。
- 报告中的行号对应种子快照 `405645d`。
