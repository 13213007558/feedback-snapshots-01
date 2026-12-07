# 代理资产目录换分类规则 · 审批复用离线核对原型

用 Ruby 标准库 `IPAddr` 对“代理资产目录分类规则更换、复用仍适用审批”做离线、可重算的区间核对。
无网络依赖、无第三方 gem；所有判定都来自 `scenario.json` 中的规则、旧许可与资产行。

## 运行

```sh
cd migration_check
ruby migration_check.rb run          # 生成 out/migration-report.json（规范 JSON）与 out/migration-report.txt（中文留证报告）
ruby migration_check.rb selftest     # 45 项断言：黄金 CIDR、65536 地址 IPAddr 穷举预言机、台账/资产一致性、换序、CIDR 重算
ruby migration_check.rb check-order  # 只跑规则/资产/许可顺序交换一致性
./run.sh                             # 等价于 run
ruby migration_check.rb run --policy amendment   # 以“明确同族修订”为主策略出报告
ruby migration_check.rb run --data 其他场景.json --out /tmp/mc-out
```

已验证环境：Ruby 4.0.7 自带 IPAddr 1.2.8（`/opt/homebrew/.../ipaddr.rb`），以及本仓库 `lib/ipaddr.rb` 的 IPAddr 1.3.1（`ruby -I.. migration_check/migration_check.rb selftest` 同样全绿）。

## 输入与留证分层

`scenario.json` 分四块：`policy`（现行策略 + 一份“明确把 IPv4-mapped IPv6 视作同族”的修订）、
`new_rules`（include/exclude）、`old_licenses`（旧审批范围）、`assets`（资产行，可为裸地址或 CIDR）。

每个原始输入在报告 `evidence_index` 中分别留下：

- `family_evidence`：`IPAddr#ipv4?/ipv6?`、`family` 常量值、`inspect`、规范地址；
- `mask_evidence`：输入前缀文本、`prefix`、合法范围（v4 0..32 / v6 0..128）、`netmask`；非法掩码捕获 `IPAddr::InvalidPrefixError`；
- `library_confirmed_range`：库计算的网络/广播点分端点与整数区间、规范 CIDR，以及用 `IPAddr#include?` 对网络/广播/网前/播后四个探针的自检；
- `coverage_evidence`：每条新旧规则的解析证据，以及按族聚合的 include/exclude/effective 区间与地址数。

## 判定口径（区间集合代数）

区间统一为闭整数区间 `[start_int, end_int]`（v4 32 位、v6 128 位），规范化后做并/交/差，
再贪心分解为最小 CIDR；报告同时给端点、整数区间、地址数和 CIDR，可用 `IPAddr` 重新解析复算。

- `carry_over`（可沿用）：`资产/许可区间 ∩ 旧许可并 ∩ 新规则有效覆盖(include 并 − exclude 并)`，且地址族闸门放行。
- `re_review`（范围变了必须重审）：`区间 ∩ 旧许可并 − 新有效覆盖`，再分 `new_exclusion`（命中新排除规则）与 `not_included`（新包含集未覆盖），原因码带规则/许可 ID。
- `family_insufficient`（地址族证据不足）：输入是 `::ffff:a.b.c.d` 这类 IPv4-mapped IPv6，而策略条款 `ipv4_mapped_ipv6_equivalence.explicitly_equates_families != true`。IPAddr 原生族是 IPv6，`IPAddr#include?` 跨族直接返回 false；此时只给“若等同”的数值推演，不作迁移结论。
- `no_existing_approval`：区间不在任何旧许可内，不能走审批复用。
- `invalid_input`：地址/掩码无法被 IPAddr 确认（样例含 `/33`、`/129`）。

族闸门是硬前置：只有策略文本明确把映射地址与嵌入 IPv4 视为同一地址族时，才把映射区间投影到低 32 位 IPv4 空间再参与许可/规则核对。

## 样例场景的实测结果（现行严格策略）

宽窄前缀安排：回环 `127.0.0.0/8`、`::1/128`；私网宽前缀 `10.0.0.0/8`（新规则）与窄许可 `10.10.0.0/16`（LIC-101，只覆盖宽前缀一部分），新规则再排除其内部更小的 `10.10.5.0/24`（NR-020）；另有 `192.168.0.0/16` vs 许可 `192.168.10.0/24`；文档段 `192.0.2.0/24`、`203.0.113.0/24` 内排除 `203.0.113.16/28`；IPv6 文档 `2001:db8::/32` 内许可 `2001:db8:abcd::/48`，再排除 `2001:db8:abcd:ef00::/56`。

权威许可台账（互斥切分，地址数对账全部成立）：

- `LIC-101 10.10.0.0/16`：可沿用 65,280 个地址 → `10.10.0.0/22`、`10.10.4.0/24`、`10.10.6.0/23`、`10.10.8.0/21`、`10.10.16.0/20`、`10.10.32.0/19`、`10.10.64.0/18`、`10.10.128.0/17`；必须重审 `10.10.5.0/24`（256，NR-020）。
- `LIC-DOC-77 203.0.113.0/24`：可沿用 240 → `203.0.113.0/28`、`203.0.113.32/27`、`203.0.113.64/26`、`203.0.113.128/25`；重审 `203.0.113.16/28`（16，NR-080）。
- `LIC-V6-DOC 2001:db8:abcd::/48`：可沿用 `2^80−2^72` 个地址（CIDR 分解见报告）；重审 `2001:db8:abcd:ef00::/56`（`2^72`，NR-100）。
- `LIC-LOOP-01 127.0.0.0/8`（16,777,216）、`LIC-LOOP6-01 ::1/128`、`LIC-192-01 192.168.10.0/24`、`LIC-DOC-01 192.0.2.0/24`：全部可沿用。
- 资产 `10.20.0.1` 在新宽前缀 10/8 内但在旧许可 10.10/16 外 → `no_existing_approval`，需新申请。
- 四个映射行 `::ffff:10.10.1.10`、`::ffff:10.10.5.20`、`::ffff:192.0.2.10`、`::ffff:172.31.9.9` 在现行策略下全部 `family_insufficient`；报告同时给出数值推演。切换到 `explicit_amendment`（明确同族条款）后分别变为：可沿用 `10.10.1.10/32`、重审 `10.10.5.20/32`（NR-020）、可沿用 `192.0.2.10/32`、无旧许可 `172.31.9.9/32`。
- `10.20.0.0/33`、`2001:db8::/129` 两个故意无效掩码进入 `invalid_input` 并保留库报错。

## 顺序一致性

引擎只依赖集合运算且输出按 ID/起点排序；`OrderCheck` 对规则、资产、许可做原样、反转、固定种子洗牌共 8 种排列，
对完整报告做规范化（递归排序 Hash 键）后取 SHA256，8 个摘要完全相同（当前代码运行前缀 `76de0de9692c9d44…`，完整值见报告第七节与 `check-order` 输出）。
自检还校验“与许可同范围的资产行”分区 CIDR 与台账逐桶一致。

## 接入真实数据

复制并改写 `scenario.json`：`policy.active.ipv4_mapped_ipv6_equivalence.explicitly_equates_families` 对应管理员签批的同族条款（必须有明确条款文本）；
`new_rules` 用 `include/exclude + cidr` 表达新分类；`old_licenses` 填审批号与范围；`assets` 填资产行输入。
运行后以 `out/migration-report.json` 作为系统间交换/归档证据，`out/migration-report.txt` 供人工复核。
