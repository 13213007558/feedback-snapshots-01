# SS-261208-B19 — zstd 中途 flush 与真正结束的双进程验收

题面：采集进程中途把 zstd 压缩输出发给另一个进程，客户端收到 flush 就把对象当完成。
本目录交付一个**可复跑、无网络、仅依赖标准库与 `zstandard`** 的双进程验收，把
“块刷新（flush block）”与“帧结束（flush frame / close）”在线格式和签收时刻上的
区别变成可执行断言，并在两套后端（CPython 的 C 扩展 `cext` 与 CFFI `cffi`）上
比对真实字节数与解压状态，同时执行 RSS 与耗时门槛。

## 一句话结论

- 每次中途 `ZSTD_e_flush`（Python 常量 `COMPRESSOBJ_FLUSH_BLOCK`；
  `ZstdCompressionWriter.flush(FLUSH_BLOCK)`，默认模式 0）只结束一个**非最后块**，
  此前写入的正文已可增量读出；此时 `ZstdDecompressionObj.eof` 仍为 `False`。
- 只有 `ZSTD_e_end`（`COMPRESSOBJ_FLUSH_FINISH`；writer 的 `FLUSH_FRAME=1` 或
  `close()`）消费到**最后块标志 + 帧尾（含 4 字节内容校验和）**后，`eof` 才为
  `True`，校验和在此过程中被验证——**这是唯一可以签收完整对象的时刻**。
- 块边界截断（包括“只缺最后 7 字节尾”）时 `decompress()` 可能不抛异常、甚至返回
  全部明文，但 `eof=False`；运输 EOF 后必须判为 `incomplete_open`。损坏负载、
  校验和错误、坏魔数抛 `ZstdError`，判为 `rejected_error`。错误流一律不得签收。
- 空输入有两种不同线格式：直接 finish 得到 13 字节带校验和的**合法空帧**
  （`eof=True`，可签收为空对象）；空输入只做 block flush 产出 **0 字节**，
  进程消失后是“无帧/无对象”，不能当成空对象签收。

> 注意两个容易踩的默认值差异：`ZstdCompressionObj.flush()` 不带参数时默认
> `COMPRESSOBJ_FLUSH_FINISH`（直接结束帧）；而 `ZstdCompressionWriter.flush()`
> 不带参数默认 `FLUSH_BLOCK`（只刷块）。验收显式传模式，不依赖默认值。

## 运行

```bash
# 环境准备（冻结的 .feedback/requirements.txt + 可编辑安装本仓库，会构建 cext 与 cffi）
bash .feedback/install.sh

# 完整验收：6 个双进程场景 × 2 后端 + 对抗字节矩阵 + 双后端比对 + 短语计时 + 16 MiB RSS
./verify/run.sh full

# 快速验收（不含 16 MiB RSS 门槛，其余全跑；约 1–2 秒）
./verify/run.sh smoke

# 只跑 16 MiB RSS 门槛
.venv/bin/python verify/zstd_flush_acceptance.py rss-check

# 回归测试（默认 cext；再用 cffi 策略跑一遍）
.venv/bin/python -m pytest tests/test_flush_acceptance.py -v
PYTHON_ZSTANDARD_IMPORT_POLICY=cffi .venv/bin/python -m pytest tests/test_flush_acceptance.py -v
```

`run.sh` 依次选择 `$ZSTD_ACCEPT_PYTHON`、`.venv/bin/python`、`PATH` 上的 `python3`，
并把额外参数透传给 harness，例如评审副本中常用的显式输出：

```bash
./verify/run.sh full \
  --workdir "$RUN_DIR/full" \
  --report "$RUN_DIR/result.json" \
  --markdown "$RUN_DIR/result.md"
```

任一断言或门槛失败时进程以退出码 `1` 结束；成功为 `0`。

## 验收覆盖（对应题面四项要求）

| 题面要求 | 场景 / 样本 | 进程形态 | 关键断言 |
| --- | --- | --- | --- |
| 多次中途刷新 | `multi_flush`（5 次 block flush + frame end） | producer↔consumer 真实管道，逐边界栅栏同步 | 每个刷新偏移等于线格式块结束偏移；该边界实读明文长度 == 累计明文；`eof=False` |
| 正常关闭 | `normal_close`（无中间刷新，一次 frame end）、`empty_close`（空输入完整空帧） | 同上 | frame-end 边界 `eof=True`、SHA-256 全量一致；空帧签收 0 字节 |
| 丢失最后一段 | `lost_tail`（4 次刷新后 `SIGKILL` 生产进程）+ 对抗样本 `lost-last-segment`、`tail-missing-1..8`、`mid-block-cut` | 管道 EOF + 独立 `file-batch` 消费进程 | 终判 `incomplete_open`、`eof=False`；最后已刷段可读但对象不完整；永不 `signed_off` |
| 刷新后继续写入 | `write_after_flush`（flush → 继续写两段 → 再 flush → … → end） | 栅栏双进程 | block flush 后压缩对象仍可写；全帧按序还原，SHA-256 一致 |
| 空输入差异 | `empty_close` vs `empty_flush_abort`（零字节）、`empty-frame-missing-checksum-byte` | 双进程 + 对抗矩阵 | 13B 空帧可签收；0 字节与截断空帧判 `incomplete_open` |
| 错误流不被静默签收 | `corrupt-payload`、`corrupt-checksum`、`garbage-magic`，读块 1 / 4096 / 65536 | `file-batch` 子进程 × 两后端 | 全部 `rejected_error`（`ZstdError`）；同一样本跨读粒度判定稳定 |
| 两套后端比对 | 全部场景与对抗样本在 `cext`/`cffi` 各跑一遍 | 每角色按 `PYTHON_ZSTANDARD_IMPORT_POLICY` 启动 | 真实线字节数相等、线字节 SHA-256 相同（同一捆绑 libzstd 1.6.0）、逐边界 `(output_bytes, eof, verdict)` 与错误类型一致 |
| 多客户端扇出 + “flush 即完成”反例 | `multi_client_fanout`：同一健康对象与丢尾工件各由 3 个独立 `consume-file` 进程（读块 1/4096/65536）消费；并用真实锁步观测重建朴素首刷签收策略 | 12 个独立消费进程 + 策略对照 | 三客户端判定与内容哈希一致（健康 `complete_signed_off`、丢尾 `incomplete_open`）；朴素策略只交付前缀（如 `multi_flush` 首刷 630B / 完整 3088B），危害被显式记录且本验收不采用该策略 |
| 16 MiB RSS < 12 MiB | `rss_16m`：确定性 16 MiB 短语压力流，64 KiB 管道读、8 KiB 喂解压 | 每后端独立 baseline 子进程 + 双进程流式管线 | 消费端 `ru_maxrss` 峰值 − 同后端基线峰值 < 12 MiB；输出 16 MiB 且 SHA-256 一致 |
| 短语料一趟 < 10 s | `phrase`：`verify/corpus/phrases.txt` 79 条短语确定性重复 256 轮（约 1.33 MiB 明文），11 次刷新 | 双进程端到端计时 | 墙钟 < 10 s（实测约 0.06 s），全量还原且 SHA-256 一致 |

## 实现与产物

- `verify/zstd_flush_acceptance.py`：全部逻辑与角色。无子命令时是驱动；角色子命令
  `producer` / `consumer` / `file-batch` / `consume-file` / `stream-producer` /
  `stream-consumer` / `rss-baseline` 由驱动以 `sys.executable` 拉起，并显式设置
  `PYTHON_ZSTANDARD_IMPORT_POLICY`。
- 锁步协议：zstd 字节走真实管道（producer stdout → consumer stdin）；驱动用两条
  JSON 控制管道在每个刷新边界让 producer 落笔、让 consumer 非阻塞排空当前可用字节并
  回传观测，因此每个边界的“可增量读取段”是在真实双进程运行中逐点测得的，而不是
  事后全量 roundtrip。
- `verify/corpus/phrases.txt`：确定性短语料（中文术语 + 英文协议词），无外部下载。
- 运行后生成：
  - `verify/acceptance-report.json`：机器可读完整报告（全部检查、边界表、对抗记录、
    后端比对、RSS/计时原始数值）；
  - `verify/ACCEPTANCE_REPORT.md`：人读报告；
  - `verify/acceptance-artifacts/`：每个场景的捕获线字节 `.zst`、角色日志、
    流式结果 JSON、对抗样本与结果 JSONL。
- `tests/test_flush_acceptance.py`：20 项 pytest 回归（语义直测 + 两个子进程门槛），
  在 `cext` 与 `cffi` 策略下均通过。

## 给独立复核者的建议探针

验收的判定契约是“**流式 `eof` 为真 + 无异常 + 内容哈希一致**”。复核时可以：

1. 直接重跑 `./verify/run.sh full`，确认退出码 0 且 `summary.all_pass=true`。
2. 用任意语言/入口对 `verify/acceptance-artifacts/artifacts/lockstep-multi_flush-cext.zst`
   做字节切分：在 `boundaries[*].wire_offset` 处截断，喂给流式解压，应复现
   “前缀可解、`eof=False`”；补全 `frame_end` 偏移后 `eof=True`。
3. 自行构造截断空帧（13 字节空校验和帧去掉末字节）对比一次性 `decompress()`
   （可能返回 `b""` 成功）与 `decompressobj().eof`（`False`）——签收必须以后者为准。
4. 用 `PYTHON_ZSTANDARD_IMPORT_POLICY=cffi` 重跑 pytest 与 `run.sh smoke`。
5. RSS 可用自己的子进程 + `ru_maxrss` 差值或 `ps -o rss=` 采样复核；本验收的
   分块流式客户端额外 RSS 实测约 2–5 MiB（门槛 12 MiB）。

本验收不修改 `zstandard` 库代码：所验证的 flush/end 线格式与 `eof` 契约在
`c-ext/compressobj.c`（`ZstdCompressionObj_flush`）、`c-ext/decompressobj.c`
（`DecompressionObj_eof` 仅在 `ZSTD_decompressStream` 返回 0 即帧完整时置真）
和 `zstandard/backend_cffi.py` 的常量/绑定中一致。
