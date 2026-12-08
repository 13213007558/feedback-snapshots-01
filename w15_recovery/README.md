# W15 诊断工具包：LevelDB repair 的 salvage 边界与三类记录定级

对应题目 `SS-261208-W15`（Plyvel / LevelDB，WAL/LSM 并发与崩溃恢复）。
目标：在**不改动原件**的前提下，用「原目录文件清单 + 独立物理读回 + 写入端确认序号」
三条证据链，判定 repair 救回的是最新权威值还是旧表同名旧代值，并把记录分为
**完整 / 旧代（待核对）/ 已删（待核对）** 三类。

## 为什么有一个 `case/`

本任务的运行环境只投放了上游 Plyvel 源码仓库（工作区根目录）与已构建的 `.venv`，
没有随题附带真实事故目录或确认清单。因此 `w15kit/build_case.py` 按题述机制
（两条事务 TX-A/TX-B 交错更新同一键 `biz:primary`、TX-A 删除 `tmp:session:7`、
整理前后各一份故障副本）用**真实 Plyvel/LevelDB 产物**构造了一个小型、确定性的
演练案例；`w15kit/` 中的扫描/对账/定级逻辑是通用的，把命令参数指向真实事故目录
与真实确认清单即可用于实战勘验。

案例设计刻意复现题述陷阱（已用真实 repair 验证）：

| 目录 | 角色 | 关键物理内容 | 普通打开 |
|---|---|---|---|
| `case/original/` | 整理后故障原目录（哈希封存、只读） | 旧表 `000005.ldb`（K=ack100 旧值、D=ack101 活值）、新表 `000007.ldb`（H=ack204）、损坏 `MANIFEST-000002`/`CURRENT` | 失败（Corruption） |
| `case/copies/post_compaction/` | 原目录的小型保全副本 | 与 `original/` 字节摘要一致 | 失败 |
| `case/copies/pre_compaction/` | 整理前保留副本 | 基线 SST（ack100/101/102）+ 交错事务 WAL `000004.log`（内序 4–7：ack201/202/203删/204） | 成功，读回业务真相 |
| `case/confirmations.jsonl` | 写入端确认序号清单（7 条，ack100–102、201–204） | 值载荷内嵌 `ack<N>` 作为跨通道锚点 | — |

对 post/original 的**克隆**执行 `plyvel.repair_db` 后，repair 成功但可见结果为：
`biz:primary=PRIMARY-OLD-ack100`（旧代误救）、`tmp:session:7=TEMP-LIVE-ack101`
（已删键复活）、`cfg:route=ROUTE-NEW-ack204`（正确）。这正是“只复数键会掩盖
同键旧代被恢复、已删记录被错误归类”的机制。

## 一键复跑

```sh
cd w15_recovery
bash run_all.sh
```

流水线（日志 `w15_recovery/run_all.log`）：

1. `build_case.py` 重建案例（真实 Plyvel 建 SST/WAL/MANIFEST，施加确定性损坏）。
2. `integrity.py seal` 对三个受保护目录生成逐文件 SHA-256 与目录摘要。
3. `inventory.py` 产出原目录文件清单。
4. `raw_scan.py` 用纯标准库流式解析 WAL 帧/WriteBatch、SST footer/index/data block、
   纯 Python Snappy 解压、MANIFEST VersionEdit，枚举全部物理版本 → `out/raw_*`。
4b. `open_probe.py` 在克隆上记录“post/original 普通打开报 Corruption、pre 打开可读真相”。
5. `repair_drill.py` 仅在 `case/work/drill_*` 一次性克隆上跑 `plyvel.repair_db`
   并读回；post 副本跑两次验证确定性。
6. `oracle_dump.py` 调用上游 `leveldbutil dump` 作第三方对照。
7. `mem_stress.py` + `memory_report.py` 用约 16 MiB 不可压缩样本验证检查器工作内存
   有界（结果 `out/memory-report.json`）。
8. `reconcile.py` 三方对账、定级并生成 `DIAGNOSIS.md` 与 `classification_table.{md,csv}`。
9. `integrity.py verify` 复核原件摘要不变；`selftest.py` 断言全部判据。

## 单独使用工具

```sh
# 独立物理读回任意 LevelDB 目录（不打开数据库、不修改任何文件）
/usr/bin/python3 w15kit/raw_scan.py --dir /path/to/db \
  --versions out/versions.jsonl --summary out/summary.json

# 只在克隆上 repair
.venv/bin/python w15kit/repair_drill.py --src /path/to/evidence \
  --drill /tmp/drill-clone --label x --out out/repair_x.json

# 封存 / 校验
/usr/bin/python3 w15kit/integrity.py seal
/usr/bin/python3 w15kit/integrity.py verify
```

依赖：构建与 repair 需要工作区 `.venv`（已安装可编辑 plyvel + 本机 LevelDB 1.23）；
独立扫描/对账/自检仅需 Python 3.9+ 标准库。`leveldbutil` 位于
`/opt/homebrew/opt/leveldb/bin/leveldbutil`（缺失时 oracle 步骤自动跳过，不影响主链）。

## 安全与资源约束

- `case/original/` 与 `case/copies/*` 构建后设为只读并在练习前后做哈希校验；
  任何 Plyvel 打开/repair 都只发生在 `case/work/` 的克隆上。
- 检查器逐块流式读取、明细即时落 JSONL；16 MiB 压力样本下解析器 Python 堆峰值
  < 1 MiB、相对解释器基线额外 RSS ≈ 2 MiB，满足“16 MiB 信封内检查内存不高于 12 MiB”。

## 交付物

- `DIAGNOSIS.md`：完整中文诊断报告（结论、证据链、三类定级表、处置建议、约束核验、交叉检查）。
- `case/out/classifications.json`：结构化定级与全部交叉检查结果。
- `case/out/classification_table.md` / `.csv`：逐物理版本定级明细。
- `case/out/repair_*.json`：各演练克隆 repair 结果与读回。
- `case/out/raw_*_versions.jsonl` / `*_summary.json`：独立物理读回。
- `case/out/oracle/`：`leveldbutil` 对照转储。
- `case/seals/manifest_before.json`：原件/副本哈希封存。
- `selftest.py`：26 项断言（含解码器向量与全部预期定级）。
