# zstd 中途 flush 与真正结束 — 双进程验收报告 (SS-261208-B19)

- 生成时间(UTC): 2026-12-08T21:29:54Z
- 环境: macOS-26.5.2-arm64-arm-64bit / Python 3.12.11
- 后端 zstd 版本: `cext`=1.6.0, `cffi`=1.6.0
- 总耗时: 1.755s; 检查项: 178/178 通过
- 结论: **✅ 全部通过**

## 语义判定（验收结论）

1. **哪一段可增量读取**：每次 `ZSTD_e_flush`（`COMPRESSOBJ_FLUSH_BLOCK` / writer `FLUSH_BLOCK`）
   都会结束当前块并把已缓冲正文作为完整非最后块写出；消费端在该边界后可用流式解压对象读出
   截至该边界的全部明文前缀，`eof=False`、无异常。报告边界表逐行给出 `wire_offset` 与
   `output_bytes == expected_plaintext`，且刷新偏移与线格式块结束偏移一致。
2. **哪一刻能签收完整对象**：只有执行 `ZSTD_e_end`（`COMPRESSOBJ_FLUSH_FINISH` / writer
   `FLUSH_FRAME` / `close()`）并消费到帧尾（最后块标志 + 4 字节内容校验和）后，
   `ZstdDecompressionObj.eof` 才为真；启用 checksum 时校验和不匹配会直接抛 `ZstdError`。
   此刻且仅此刻客户端可把对象标记为 `complete_signed_off`。
3. **错误流不能被静默签收**：块边界截断（含只缺最后 7 字节尾）时 `decompress()` 可能不报错、
   也能返回全部正文，但 `eof=False`，运输层 EOF 后必须判为 `incomplete_open`；
   负载损坏/校验和错误/坏魔数抛出 `ZstdError`，判为 `rejected_error`。
   一次性 `decompress()` 或 `read()` 在部分截断空帧/开放帧上可能返回前缀甚至空结果，
   因此签收契约以流式 `eof` 为准，不能用“没抛异常”代替完成态。
4. **空输入的两种表现**：`compressobj()` 直接 finish 产出 13 字节带校验和空帧
   （`eof=True`，明文长度 0，可合法签收）；空输入只做 block flush 产出 **0 字节**，
   进程消失后消费端看到零字节流且 `eof=False`，属于“无对象”，不得签收为空对象。

## 性能与资源门槛

| 门槛 | 后端 | 实测 | 限制 | 结果 |
| --- | --- | --- | --- | --- |
| 16 MiB 健康输入消费端额外峰值 RSS | `cext` | 2.469 MiB（基线 28.578 / 峰值 31.047 MiB）；线字节 233862；sha256 一致=True | < 12 MiB | ✅ |
| 16 MiB 健康输入消费端额外峰值 RSS | `cffi` | 2.156 MiB（基线 29.188 / 峰值 31.344 MiB）；线字节 233862；sha256 一致=True | < 12 MiB | ✅ |
| 短语料本地一趟（双进程，1331200B 明文 → 25556B 线） | `cext` | 0.0561s，flush 11 次，sha 一致=True | < 10s | ✅ |
| 短语料本地一趟（双进程，1331200B 明文 → 25556B 线） | `cffi` | 0.0644s，flush 11 次，sha 一致=True | < 10s | ✅ |

RSS 方法：每个后端先跑全新 `rss-baseline` 子进程（导入后端、构造上下文并预热），
再跑真实双进程 16 MiB 流式管线，消费端以 `getrusage(RUSAGE_SELF).ru_maxrss`（macOS 为字节）
报告峰值；额外 RSS = 消费端峰值 − 同后端基线峰值。管道按 64 KiB 读取、
再按 8 KiB 切片喂入解压对象以限制单次输出展开，输出分块落盘并增量 SHA-256，
内存不随 16 MiB 输入增长。

## 双后端字节数与状态比对

| 场景 | cext 线字节 | cffi 线字节 | 字节完全一致 | 边界状态一致 | 终判一致 |
| --- | --- | --- | --- | --- | --- |
| `multi_flush` | 324 | 324 | ✅ | ✅ | ✅ |
| `normal_close` | 191 | 191 | ✅ | ✅ | ✅ |
| `write_after_flush` | 300 | 300 | ✅ | ✅ | ✅ |
| `empty_close` | 13 | 13 | ✅ | ✅ | ✅ |
| `lost_tail` | 246 | 246 | ✅ | ✅ | ✅ |
| `empty_flush_abort` | 0 | 0 | ✅ | ✅ | ✅ |

对抗样本分类跨后端一致: ✅

## 双进程场景边界观测（cext / cffi 同构）

| 场景 | 后端 | 步 | 动作 | 线偏移 | 期望明文 | 实读明文 | eof | 判定 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `multi_flush` | `cext` | 1 | flush_block | 78 | 630 | 630 | False | `incomplete_open` |
| `multi_flush` | `cext` | 3 | flush_block | 139 | 1278 | 1278 | False | `incomplete_open` |
| `multi_flush` | `cext` | 5 | flush_block | 195 | 1768 | 1768 | False | `incomplete_open` |
| `multi_flush` | `cext` | 7 | flush_block | 258 | 2608 | 2608 | False | `incomplete_open` |
| `multi_flush` | `cext` | 9 | flush_block | 317 | 3088 | 3088 | False | `incomplete_open` |
| `multi_flush` | `cext` | 10 | frame_end | 324 | 3088 | 3088 | True | `complete_signed_off` |
| `multi_flush` | `cffi` | 1 | flush_block | 78 | 630 | 630 | False | `incomplete_open` |
| `multi_flush` | `cffi` | 3 | flush_block | 139 | 1278 | 1278 | False | `incomplete_open` |
| `multi_flush` | `cffi` | 5 | flush_block | 195 | 1768 | 1768 | False | `incomplete_open` |
| `multi_flush` | `cffi` | 7 | flush_block | 258 | 2608 | 2608 | False | `incomplete_open` |
| `multi_flush` | `cffi` | 9 | flush_block | 317 | 3088 | 3088 | False | `incomplete_open` |
| `multi_flush` | `cffi` | 10 | frame_end | 324 | 3088 | 3088 | True | `complete_signed_off` |
| `normal_close` | `cext` | 3 | frame_end | 191 | 2634 | 2634 | True | `complete_signed_off` |
| `normal_close` | `cffi` | 3 | frame_end | 191 | 2634 | 2634 | True | `complete_signed_off` |
| `write_after_flush` | `cext` | 1 | flush_block | 75 | 684 | 684 | False | `incomplete_open` |
| `write_after_flush` | `cext` | 4 | flush_block | 191 | 1886 | 1886 | False | `incomplete_open` |
| `write_after_flush` | `cext` | 6 | flush_block | 238 | 2336 | 2336 | False | `incomplete_open` |
| `write_after_flush` | `cext` | 8 | frame_end | 300 | 3092 | 3092 | True | `complete_signed_off` |
| `write_after_flush` | `cffi` | 1 | flush_block | 75 | 684 | 684 | False | `incomplete_open` |
| `write_after_flush` | `cffi` | 4 | flush_block | 191 | 1886 | 1886 | False | `incomplete_open` |
| `write_after_flush` | `cffi` | 6 | flush_block | 238 | 2336 | 2336 | False | `incomplete_open` |
| `write_after_flush` | `cffi` | 8 | frame_end | 300 | 3092 | 3092 | True | `complete_signed_off` |
| `empty_close` | `cext` | 0 | frame_end | 13 | 0 | 0 | True | `complete_signed_off` |
| `empty_close` | `cffi` | 0 | frame_end | 13 | 0 | 0 | True | `complete_signed_off` |
| `lost_tail` | `cext` | 1 | flush_block | 75 | 684 | 684 | False | `incomplete_open` |
| `lost_tail` | `cext` | 3 | flush_block | 135 | 1392 | 1392 | False | `incomplete_open` |
| `lost_tail` | `cext` | 5 | flush_block | 191 | 2016 | 2016 | False | `incomplete_open` |
| `lost_tail` | `cext` | 7 | flush_block | 246 | 2628 | 2628 | False | `incomplete_open` |
| `lost_tail` | `cffi` | 1 | flush_block | 75 | 684 | 684 | False | `incomplete_open` |
| `lost_tail` | `cffi` | 3 | flush_block | 135 | 1392 | 1392 | False | `incomplete_open` |
| `lost_tail` | `cffi` | 5 | flush_block | 191 | 2016 | 2016 | False | `incomplete_open` |
| `lost_tail` | `cffi` | 7 | flush_block | 246 | 2628 | 2628 | False | `incomplete_open` |
| `empty_flush_abort` | `cext` | 0 | flush_block | 0 | 0 | 0 | False | `incomplete_open` |
| `empty_flush_abort` | `cffi` | 0 | flush_block | 0 | 0 | 0 | False | `incomplete_open` |

## 对抗字节流矩阵

| 后端 | 样本 | 读块 | 字节 | 判定 | 期望 | 错误 | 结果 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `cext` | `lost-last-segment` | 4096 | 238 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cext` | `tail-missing-1` | 4096 | 299 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cext` | `tail-missing-2` | 4096 | 298 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cext` | `tail-missing-3` | 4096 | 297 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cext` | `tail-missing-4` | 4096 | 296 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cext` | `tail-missing-5` | 4096 | 295 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cext` | `tail-missing-6` | 4096 | 294 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cext` | `tail-missing-7` | 4096 | 293 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cext` | `tail-missing-8` | 4096 | 292 | `incomplete_open` | `not_signed` |  | ✅ |
| `cext` | `mid-block-cut` | 4096 | 42 | `incomplete_open` | `not_signed` |  | ✅ |
| `cext` | `corrupt-payload` | 4096 | 300 | `rejected_error` | `rejected_error` | ZstdError | ✅ |
| `cext` | `corrupt-checksum` | 4096 | 300 | `rejected_error` | `rejected_error` | ZstdError | ✅ |
| `cext` | `garbage-magic` | 4096 | 140 | `rejected_error` | `rejected_error` | ZstdError | ✅ |
| `cext` | `zero-bytes` | 4096 | 0 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cext` | `empty-valid-frame` | 4096 | 13 | `complete_signed_off` | `complete_signed_off` |  | ✅ |
| `cext` | `empty-frame-missing-checksum-byte` | 4096 | 12 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cext` | `empty-frame-no-checksum-footer` | 4096 | 9 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cext` | `lost-last-segment__chunk1` | 1 | 238 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cext` | `lost-last-segment__chunk65536` | 65536 | 238 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cext` | `corrupt-payload__chunk1` | 1 | 300 | `rejected_error` | `rejected_error` | ZstdError | ✅ |
| `cext` | `corrupt-payload__chunk65536` | 65536 | 300 | `rejected_error` | `rejected_error` | ZstdError | ✅ |
| `cext` | `empty-frame-missing-checksum-byte__chunk1` | 1 | 12 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cext` | `empty-frame-missing-checksum-byte__chunk65536` | 65536 | 12 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cext` | `empty-valid-frame__chunk1` | 1 | 13 | `complete_signed_off` | `complete_signed_off` |  | ✅ |
| `cext` | `empty-valid-frame__chunk65536` | 65536 | 13 | `complete_signed_off` | `complete_signed_off` |  | ✅ |
| `cffi` | `lost-last-segment` | 4096 | 238 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cffi` | `tail-missing-1` | 4096 | 299 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cffi` | `tail-missing-2` | 4096 | 298 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cffi` | `tail-missing-3` | 4096 | 297 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cffi` | `tail-missing-4` | 4096 | 296 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cffi` | `tail-missing-5` | 4096 | 295 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cffi` | `tail-missing-6` | 4096 | 294 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cffi` | `tail-missing-7` | 4096 | 293 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cffi` | `tail-missing-8` | 4096 | 292 | `incomplete_open` | `not_signed` |  | ✅ |
| `cffi` | `mid-block-cut` | 4096 | 42 | `incomplete_open` | `not_signed` |  | ✅ |
| `cffi` | `corrupt-payload` | 4096 | 300 | `rejected_error` | `rejected_error` | ZstdError | ✅ |
| `cffi` | `corrupt-checksum` | 4096 | 300 | `rejected_error` | `rejected_error` | ZstdError | ✅ |
| `cffi` | `garbage-magic` | 4096 | 140 | `rejected_error` | `rejected_error` | ZstdError | ✅ |
| `cffi` | `zero-bytes` | 4096 | 0 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cffi` | `empty-valid-frame` | 4096 | 13 | `complete_signed_off` | `complete_signed_off` |  | ✅ |
| `cffi` | `empty-frame-missing-checksum-byte` | 4096 | 12 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cffi` | `empty-frame-no-checksum-footer` | 4096 | 9 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cffi` | `lost-last-segment__chunk1` | 1 | 238 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cffi` | `lost-last-segment__chunk65536` | 65536 | 238 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cffi` | `corrupt-payload__chunk1` | 1 | 300 | `rejected_error` | `rejected_error` | ZstdError | ✅ |
| `cffi` | `corrupt-payload__chunk65536` | 65536 | 300 | `rejected_error` | `rejected_error` | ZstdError | ✅ |
| `cffi` | `empty-frame-missing-checksum-byte__chunk1` | 1 | 12 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cffi` | `empty-frame-missing-checksum-byte__chunk65536` | 65536 | 12 | `incomplete_open` | `incomplete_open` |  | ✅ |
| `cffi` | `empty-valid-frame__chunk1` | 1 | 13 | `complete_signed_off` | `complete_signed_off` |  | ✅ |
| `cffi` | `empty-valid-frame__chunk65536` | 65536 | 13 | `complete_signed_off` | `complete_signed_off` |  | ✅ |

## 多客户端扇出与“flush 即完成”反例

同一对象字节由 **3 个独立消费进程**（读块 1 / 4096 / 65536）各自签收，结果必须一致：

| 后端 | 工件 | 期望 | 三客户端判定 | 明文字节一致 |
| --- | --- | --- | --- | --- |
| `cext` | `healthy-object` | `complete_signed_off` | client-gran1=`complete_signed_off`, client-gran4096=`complete_signed_off`, client-gran65536=`complete_signed_off` | ✅ |
| `cext` | `lost-last-segment` | `incomplete_open` | client-gran1=`incomplete_open`, client-gran4096=`incomplete_open`, client-gran65536=`incomplete_open` | ✅ |
| `cffi` | `healthy-object` | `complete_signed_off` | client-gran1=`complete_signed_off`, client-gran4096=`complete_signed_off`, client-gran65536=`complete_signed_off` | ✅ |
| `cffi` | `lost-last-segment` | `incomplete_open` | client-gran1=`incomplete_open`, client-gran4096=`incomplete_open`, client-gran65536=`incomplete_open` | ✅ |

朴素策略“第一次 flush 就签收”的反例（取自真实锁步观测，非事后假设）：

| 场景 | 后端 | 朴素签收步 | 线偏移 | 朴素交付明文 | 完整对象明文 | 危害成立 |
| --- | --- | --- | --- | --- | --- | --- |
| `multi_flush` | `cext` | step 1 | 78 | 630B | 3088B | ❌ 错误签收前缀 |
| `write_after_flush` | `cext` | step 1 | 75 | 684B | 3092B | ❌ 错误签收前缀 |
| `lost_tail` | `cext` | step 1 | 75 | 684B | 2628B | ❌ 错误签收前缀 |
| `multi_flush` | `cffi` | step 1 | 78 | 630B | 3088B | ❌ 错误签收前缀 |
| `write_after_flush` | `cffi` | step 1 | 75 | 684B | 3092B | ❌ 错误签收前缀 |
| `lost_tail` | `cffi` | step 1 | 75 | 684B | 2628B | ❌ 错误签收前缀 |

> 上表证明：按 flush 签收的客户端只会拿到第一个块边界之前的前缀；本验收的诚实客户端一律等到 frame-end `eof=True` 才签收。

## 复跑方式

```bash
# 首次（若 .venv 未安装本库与两套后端）
bash .feedback/install.sh

# 完整双进程验收（功能矩阵 + 对抗矩阵 + 双后端比对 + 短语计时 + 16MiB RSS）
./verify/run.sh full

# 快速功能/对抗/比对/短语门槛（不含 16MiB RSS）
./verify/run.sh smoke

# 仅 16MiB RSS 门槛
.venv/bin/python verify/zstd_flush_acceptance.py rss-check

# 回归测试（可用 PYTHON_ZSTANDARD_IMPORT_POLICY=cffi 再跑一遍）
.venv/bin/python -m pytest tests/test_flush_acceptance.py -v
```

原始工件（每条线字节、捕获 `.zst`、角色日志、JSON 结果）位于 `verify/acceptance-artifacts/`；机器可读报告为 `verify/acceptance-report.json`。

