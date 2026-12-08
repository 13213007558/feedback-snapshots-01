# W15 诊断报告：Plyvel/LevelDB repair 的 salvage 边界与三类记录定级

- 题目：SS-261208-W15（WAL/LSM 并发与崩溃恢复）
- 生成时间（UTC）：2026-12-08T20:15:23.767055+00:00
- 案例根目录：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261209-0000-system-storage/jobs/74786/workspace/w15_recovery/case`
- 方法：原目录文件清单与哈希封存 → 纯标准库流式物理读回（WAL/SST/MANIFEST） → 写入端确认序号清单对账 → 仅在一次性演练克隆上执行 `plyvel.repair_db` → 三方定级。

## 1. 结论（先回答核心疑问）

对**整理后故障原目录**的演练克隆执行 repair 后，工具确实跑完并返回了 3 个键，但它救回的**不是**写入端确认的最新业务状态：

| 业务键 | 写入端最新确认（权威真相） | post/original repair 实际救回 | 判定 |
|---|---|---|---|
| `biz:primary` | ack 202 put `PRIMARY-T2-FINAL-ack202` | ack 100 `PRIMARY-OLD-ack100` | **旧代·待核对** |
| `tmp:session:7` | ack 203 delete（删除） | ack 101 `TEMP-LIVE-ack101` | **已删·复活待核对** |
| `cfg:route` | ack 204 put `ROUTE-NEW-ack204` | ack 204 `ROUTE-NEW-ack204` | **完整·权威** |

因此：
- **可继续当权威数据**：`cfg:route`（ack 204，完整，四通道一致）；以及经整理前副本与确认清单双重核实的 `biz:primary` 最新值 `PRIMARY-T2-FINAL-ack202`（ack 202）和 `tmp:session:7` 的**已删除**状态（ack 203）——这两项的权威证据来自整理前副本的完整 WAL，不是 post 故障目录的 repair 输出。
- **只能留作待核对、禁止直接发布**：post repair 从旧表 SST 救回的 `biz:primary=PRIMARY-OLD-ack100`（旧代同名值）与 `tmp:session:7=TEMP-LIVE-ack101`（已删键被复活）。若只做“repair 后数键”的粗检，会把 3 个键全部当成救回成功，正好掩盖这两类错误。

## 2. 现场与证据材料

本环境的工作区只包含上游 Plyvel 源码与已构建的 `.venv`，没有随题投放的真实事故目录。为让诊断可复跑、可验证，`build_case.py` 用**真实 Plyvel/LevelDB 产物**按题述机制构建了一个小型演练案例（两条事务 TX-A/TX-B 交错，提交顺序 201→202→203→204）：

- `case/original/`：整理后故障原目录（封存、只读）。含旧代表 `000005.ldb`（`biz:primary@ack100`、`tmp:session:7@ack101`）、新表 `000007.ldb`（`cfg:route@ack204`）、空 `000008.log`、被故意损坏的 `MANIFEST-000002` 与指向它的 `CURRENT`；普通打开报 `Corruption: no meta-nextfile entry in descriptor`（实验中为 CURRENT 指向缺失文件等同类描述符错误）。
- `case/copies/pre_compaction/`：整理前保留的故障副本（封存、只读）。含基线 SST `000005.ldb`（ack100/101/102，内序 1–3）与完整交错事务 WAL `000004.log`（内序 4–7：ack201 put K、ack202 put K 最新、ack203 删 D、ack204 put H）。
- `case/copies/post_compaction/`：原目录的小型保全副本，与 `original/` 字节摘要完全一致。
- `case/confirmations.jsonl`：写入端确认序号清单（7 条确认：基线 100–102 与事故 201–204），值载荷内嵌 `ack<N>` 作为跨通道对账锚点。
- 工具包 `w15kit/` 是通用的：把 `--dir/--src` 指向真实事故目录与真实确认清单即可对原件做同样勘验；所有 repair 调用都只作用于 `case/work/` 下的克隆。

## 3. 三条证据链的对照结果

### 3.1 原目录文件清单与摘要（不打开数据库）

| 目录 | 文件数 | 字节数 | 目录 SHA-256（前 20） |
|---|---:|---:|---|
| `copy_post_compaction` | 7 | 1027 | `06b3ba8406ae549fdfc6` |
| `copy_pre_compaction` | 6 | 1132 | `eb99662c145fdd5fa341` |
| `original` | 7 | 1027 | `06b3ba8406ae549fdfc6` |

全部文件逐个计算 SHA-256 并生成规范目录摘要；练习结束后 `integrity.py verify` 重新计算，三个受保护目录与封存摘要逐文件一致（见交叉检查）。

### 3.2 独立物理读回（纯标准库流式解析，不经 Plyvel 打开）

`raw_scan.py` 直接解析 LevelDB 日志帧（32 KiB 块、CRC 头、分片重组）、WriteBatch、SSTable footer/index/data block 与纯 Python Snappy 解压，枚举**每个物理版本**（含旧版本与删除标记）。解析结果与上游 `leveldbutil dump` 逐条一致（oracle 转储存于 `case/out/oracle/`）。关键链：

```
[post/original 000005.ldb] biz:primary      seq=1 PUT ack=100 PRIMARY-OLD-ack100   <- repair 实际发布(旧代)
[post/original 000005.ldb] tmp:session:7    seq=2 PUT ack=101 TEMP-LIVE-ack101     <- repair 复活(已删)
[post/original 000007.ldb] cfg:route        seq=1 PUT ack=204 ROUTE-NEW-ack204     <- 完整一致
[pre 000005.ldb]          biz:primary       seq=1 PUT ack=100 PRIMARY-OLD-ack100 (旧表)
[pre 000005.ldb]          tmp:session:7     seq=2 PUT ack=101 TEMP-LIVE-ack101 (旧表)
[pre 000005.ldb]          cfg:route         seq=3 PUT ack=102 ROUTE-OLD-ack102 (旧表)
[pre 000004.log WAL]     biz:primary       seq=4 PUT ack=201 PRIMARY-T1-ack201 (TX-A 中间代)
[pre 000004.log WAL]     biz:primary         seq=5 PUT ack=202 PRIMARY-T2-FINAL-ack202 (TX-B 最新权威)
[pre 000004.log WAL]     tmp:session:7      seq=6 DEL          ack=203 (TX-A 删除, 权威)
[pre 000004.log WAL]     cfg:route         seq=7 PUT ack=204 ROUTE-NEW-ack204 (TX-B 最新)
```

### 3.3 repair 演练与确认号对账

repair 只在 `case/work/` 的一次性克隆上执行（`repair_drill.py`），并对 post 副本做了两次独立克隆验证确定性：

| 演练克隆 | repair | 可见键与值（ack） |
|---|---|---|
| `original` | 成功 | biz:primary=PRIMARY-OLD-ack100 (ack 100)；cfg:route=ROUTE-NEW-ack204 (ack 204)；tmp:session:7=TEMP-LIVE-ack101 (ack 101) |
| `post` | 成功 | biz:primary=PRIMARY-OLD-ack100 (ack 100)；cfg:route=ROUTE-NEW-ack204 (ack 204)；tmp:session:7=TEMP-LIVE-ack101 (ack 101) |
| `pre` | 成功 | biz:primary=PRIMARY-T2-FINAL-ack202 (ack 202)；cfg:route=ROUTE-NEW-ack204 (ack 204) |
| `post_repeat` | 成功 | biz:primary=PRIMARY-OLD-ack100 (ack 100)；cfg:route=ROUTE-NEW-ack204 (ack 204)；tmp:session:7=TEMP-LIVE-ack101 (ack 101) |

对账规则：以确认清单中每个键的最大 `confirm_no` 为业务真相；repair/物理读回值内嵌的 ack 与其比对。repair 本身只扫描 SST/WAL 并保留内部序号，**不含任何业务确认信息**，因此无法区分“最新值”与“旧表里同名值”，也无法知道某个活值对应的键已被业务确认删除。

## 4. 三类记录定级

完整明细表见 `case/out/classification_table.md` 与 `case/out/classification_table.csv`；摘要：

下表统计覆盖 original/post/pre 三个扫描通道的全部物理版本行（同一物理证据在原件与保全副本中各计一次）；按业务记录去重后的三类 archetype 见上方第 1 节与明细表坐标。

- **完整（可继续权威）**：5 个版本行——H=ack204 在 original/post SST 与 pre WAL/repair 全通道一致；K 的最新值 ack202 与 D 的删除 ack203 在整理前 WAL 中完整可读并与确认清单一致。
- **旧代（留待核对，禁止发布）**：5 个版本行——最危险的是 post/original repair 实际发布的 `K=PRIMARY-OLD-ack100`（旧表 `000005.ldb` 内序 1，原件与 post 副本各一）；另有被 ack202 取代的中间代 `K=PRIMARY-T1-ack201`（pre WAL 内序 4）、`H=ROUTE-OLD-ack102`（pre 基线 SST 内序 3）以及 pre 旧表中的 K-old 副本。
- **已删（不可误复活）**：3 个版本行——`D=tmp:session:7` 的旧活值 `TEMP-LIVE-ack101`（旧表 `000005.ldb` 内序 2）在 original/post/pre 三处物理存在，并被 post/original repair 重新救出且在修复库可见；而写入端 ack203 确认删除、整理前 WAL 内序 6 为 tombstone、pre repair 读回该键不存在。

## 5. 处置建议（只动演练副本，原件不动）

1. **冻结发布**：不要直接采用 `case/work/drill_original`/`drill_post` 的 repair 读回作为维护端新库数据；其中 K-old 与 D-live 标记隔离。
2. **恢复权威 K**：从封存的 `copies/pre_compaction` 克隆出演练库，其 WAL 重放/repair 已证明得到 `K=PRIMARY-T2-FINAL-ack202`；或请写入端按确认清单重放 ack202。恢复后在新演练库上再次 raw 读回 + 确认号比对，通过后才允许晋升维护端。
3. **维持 D 删除**：以 ack203 与 pre WAL tombstone 为准，在修复库上重放删除（或用 pre 克隆的正确状态），确认 `tmp:session:7` 不可读；旧 SST 中 `TEMP-LIVE-ack101` 仅作取证保留。
4. **保留 H**：`cfg:route=ROUTE-NEW-ack204` 无需处理。
5. **原件保全**：`original/` 与两份副本保持只读封存；任何正式修复都先在克隆上验证，并在操作前后复核 `case/seals/manifest_before.json` 摘要。

## 6. 约束核验

- 检查器为纯标准库流式解析：WAL 按 32 KiB 块、SST 按 block 逐块生成、明细即时写 JSONL，不整文件/整库载入；正式案例解析器 Python 分配峰值约 75.5 KiB。
- 约 16 MiB 压力样本（4096 键、盘上 16.23 MiB，值为不可压缩随机字节）下：解析器 Python 堆峰值 0.755 MiB，扫描进程 RSS 峰值 23.56 MiB（含解释器/原生库基线 20.39 MiB），相对基线的额外 RSS 约 3.17 MiB；最大检查工作集 0.755 MiB，判定：满足 16 MiB 信封内检查工作内存不高于 12 MiB。
- 原件摘要：练习前后三个受保护目录 SHA-256 摘要一致（`integrity.py verify`，见交叉检查）。
- repair 范围：仅 `case/work/drill_*` 一次性克隆；封存目录未被 Plyvel 打开或写入。

## 7. 复跑

```sh
cd w15_recovery && bash run_all.sh        # 重建案例并完成全部勘验、对账、自检
# 或分步：build_case -> integrity seal -> raw_scan x3 -> repair_drill x4
#         -> oracle_dump -> memory_report -> reconcile -> integrity verify -> selftest
```

## 8. 交叉检查

| 检查 | 结果 | 说明 |
|---|---|---|
| original_and_post_copy_byte_identical | ✅ 通过 | original=06b3ba8406ae549f post=06b3ba8406ae549f |
| post_repair_trap_reproduced | ✅ 通过 | post repair returns old K ack100, resurrected D ack101, correct H ack204 |
| open_symptom_on_clones | ✅ 通过 | original/post clones fail to open with Corruption; pre clone opens and reads K=ack202 truth |
| pre_repair_matches_confirmation_truth | ✅ 通过 | pre repair returns K=ack202, H=ack204 and no D (delete ack203) |
| repair_outcome_deterministic_across_clones | ✅ 通过 | compared clones: ['original', 'post', 'post_repeat'] |
| pre_raw_chain_contains_interleaved_truth | ✅ 通过 | raw WAL/SST scan + ack correlation finds K ack202 put, D ack203 tombstone, H ack204 put in the pre copy |
| oracle:original__000005.ldb.txt | ✅ 通过 | all expected tokens present |
| oracle:original__000007.ldb.txt | ✅ 通过 | all expected tokens present |
| oracle:pre__000004.log.txt | ✅ 通过 | all expected tokens present |
| oracle:repair_post__000005.ldb.txt | ✅ 通过 | all expected tokens present |
| leveldbutil_available | ✅ 通过 | /opt/homebrew/opt/leveldb/bin/leveldbutil |
| checker_memory_within_12mib_working_set | ✅ 通过 | max_checker_working_set=0.755 MiB; stress(16MiB) py_peak=0.755 MiB; stress_extra_rss=3.17 MiB; budget=12 MiB |

