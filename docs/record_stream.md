# MessagePack::RecordStream — 短写 IO 下的完整对象边界与失败恢复

面向“Ruby + MessagePack 向只能分次接受数据的接收端连续写记录”的场景。
提供带边界帧的流式写入/读取、最后完整对象位置确认、失败围栏与重连重发契约，
并附带两套可运行验收（有限容量 IO 替身 + 真实 `IO.pipe`）和 32 MiB 内存预算测量。

## 1. 问题机制

- `MessagePack.pack(obj)` / `MessagePack::Packer` 的“编码完成”只表示字节已经进入
  Packer 自己的缓冲，不表示目的地 IO 已经收完。上游 `Packer#write_to`
  （`ext/msgpack/packer_class.c`）与 C 层 `msgpack_buffer_flush_to_io`
  （`ext/msgpack/buffer.c`）对每个缓冲块只调用一次 `io.write(chunk)`，
  并不按返回的字节数续传。真实 `IO#write` 会在 Ruby 层写满；但有限容量替身、
  带容量上限的接收端、管道背压下的短写，都会让一个对象的字节只落地一部分。
- 裸 MessagePack 拼接流是“自描述”的，却没有传输层记录边界。大对象被截断后，
  解包器仍按该对象头部声明的长度等待后续字节；调用方若在同一逻辑流上继续写下一个
  对象，新字节只会被当成半个对象的内容，永远无法重新对齐。实测裸流场景：
  第一个小对象由真实 `MessagePack::Unpacker` 正确交付，第二个大对象截断后
  `unpack` 抛出 `EOFError: end of buffer reached`，后续对象不可达。

## 2. 帧格式（大端）

每个记录封装为一帧，MessagePack 负载原样放在帧内：

| 字段 | 长度 | 说明 |
| --- | --- | --- |
| magic | 4 | 固定 `"MPRS"` |
| version | 1 | 当前为 `1` |
| flags | 1 | 保留，当前为 `0` |
| sequence | 8 | `uint64 BE`，同一 Writer 会话内从 `start_sequence` 单调递增 |
| payload_length | 8 | `uint64 BE`，MessagePack 负载字节数 |
| payload | N | `MessagePack.pack(record)` 的完整字节 |
| crc32 | 4 | `uint32 BE`，对 `header + payload` 的 CRC32 |

固定帧头 22 字节，帧尾 4 字节，单帧开销 26 字节。帧自带长度与序号，
接收端可以精确知道“一帧是否完整”，尾部残缺时给出带偏移/阶段/长度的明确错误，
而不是依赖 MessagePack 内部对齐或永久阻塞。

## 3. 核心契约

- **提交点 = 整帧全部被目的地接受**。`Writer#write_record` 内部用
  `write_all` 按 `write_chunk_size`（默认 64 KiB）切片，并严格按 `io.write`
  返回的字节数续传，吸收对象内短写、`Errno::EINTR`、0 字节等情况；
  只有头 + 负载 + CRC 全部写完，才推进 `committed_offset` 与序号，
  并返回 `Receipt(sequence, start_offset, end_offset, payload_bytes, frame_bytes)`。
- **最后完整对象的位置**：`Writer#committed_offset`（别名 `last_complete_offset`）
  是底层字节流中最后一个完整帧的结束偏移；`Writer#last_receipt` 给出该对象的
  序号与 `[start_offset, end_offset]`。读取端 `Reader#consumed_offset` 与
  `DeliveredRecord#offset/end_offset` 是真实解包器侧的消费位置，测试中二者逐帧相等。
- **失败即围栏**：帧投递途中任何异常都会把 Writer 置为 `broken`，
  记录 `FailureInfo(sequence, frame_start_offset, frame_bytes_accepted, committed_offset, cause)`，
  并抛出 `RecordStream::WriteError`（`#failure` 与 Ruby 自动保留的 `#cause`
  指向原始 IO 错误，如 `Errno::EIO` / `Errno::EPIPE`）。此后再调用
  `write_record` 一律抛 `BrokenStreamError`，且不会触碰底层 IO（不追加任何字节）。
  注意：对象本身无法被 MessagePack 编码时（如不可序列化）发生在投递之前，
  不会围栏，调用方修正对象后可在同一 Writer 重试。
- **重试必须换流、重发整帧**：旧流里已经有失败帧的前缀，不能在旧流上续写。
  `Session#reconnect(new_io)` 会创建新 Writer，序号从失败帧的序号继续
  （序号只在整帧成功后递增）；调用方把同一个记录对象在新目的地重发，再继续后续记录。
  旧流的接收结果是“前 k 个完整对象 + 一个明确报错的坏尾”，新流交付从失败序号开始的后缀，
  两段拼接即完整序列且恰好一次。

## 4. 用法

```ruby
require "msgpack/record_stream"

RS = MessagePack::RecordStream

# 写：任意响应 #write(String) -> Integer 的目的地（真实 IO、IO.pipe 写端、测试替身）
writer = RS::Writer.new(io, write_chunk_size: 64 * 1024)
receipt = writer.write_record({ "id" => 1, "payload" => "..." })
writer.committed_offset        # 最后一个完整帧的结束偏移
writer.last_receipt.end_offset # 同上，且带 sequence

# 读：任意响应 #read(n) -> String/nil 的来源；负载用真实 MessagePack::Unpacker 解码
reader = RS::Reader.new(io)
reader.each do |record|
  record.object        # 真实解包器交付的 Ruby 对象
  record.sequence      # 帧序号
  record.offset        # 该帧在流中的起始字节位置
  record.end_offset    # 结束字节位置（= 下一帧起点）
end
reader.consumed_offset # 已完整消费的字节数

# 失败 -> 围栏 -> 换流重发
session = RS::Session.new(io)
begin
  session.write_record(big_record)
rescue RS::WriteError => e
  e.failure.sequence            # 失败帧序号
  e.failure.frame_start_offset   # 最后完整边界
  e.failure.frame_bytes_accepted # 坏尾前缀长度
  e.cause                       # 原始 IO 异常
end
raise "stream fenced" unless session.broken?
session.reconnect(fresh_io)     # 新管道/重连后的 IO；next_sequence == 失败序号
session.write_record(big_record) # 整帧重发
session.write_record(next_record)
```

自定义 IO 替身只需实现 `write(str)` 并返回实际接受的字节数（短写即可）；
读取来源实现 `read(n)`，到达 EOF 返回 `nil` 或空串。

## 5. 错误类型

| 异常 | 触发条件 | 关键属性 |
| --- | --- | --- |
| `RecordStream::WriteError` | 帧未能完整投递，Writer 已围栏 | `#failure`（`FailureInfo`）、`#cause` 为原始异常 |
| `RecordStream::BrokenStreamError` | 对已失败的 Writer/Session 继续写 | — |
| `RecordStream::TruncatedFrameError` | 流在帧头/负载/CRC 中段结束 | `frame_offset`、`sequence`、`phase`(`:header/:payload/:crc`)、`expected_bytes`、`available_bytes` |
| `RecordStream::BadMagicError` | 帧首 magic 不符 | `offset`、`actual` |
| `RecordStream::UnsupportedVersionError` | 版本号不支持 | `offset`、`version` |
| `RecordStream::InvalidFrameError` | 长度字段不合理 | `offset`、`sequence`、`declared_length` |
| `RecordStream::ChecksumError` | CRC32 不符（损坏/错位） | `sequence`、`offset`、`expected_crc`、`actual_crc` |
| `RecordStream::DecodeError` | 负载未通过真实 MessagePack 解包 | `sequence`、`offset`、`#cause` |

不加帧的裸 MessagePack 流在尾部截断时，真实解包器抛 `EOFError`
（`end of buffer reached`），遇到非法字节抛 `MessagePack::MalformedFormatError`；
验收脚本第 1 节对该原始行为做了固化复现。

## 6. 验收与实测

一键运行（使用仓库自带 `.feedback/ruby-env.sh` 与 `.venv/gems` 中的 msgpack/rspec）：

```sh
bash scripts/acceptance.sh
```

也可分开运行：

```sh
bash .feedback/ruby-env.sh scripts/verify_record_stream.rb
bash .feedback/ruby-env.sh .venv/gems/bin/rspec spec/record_stream_spec.rb --format documentation
python3 scripts/measure_memory_rss.py
```

覆盖矩阵（两套夹具各跑一遍）：

- **有限容量标准 IO 替身**（`spec/support/record_stream_fakes.rb` 的 `CapacityIO`，
  每次 `write` 最多接受 37/2048/4096 字节，可注入延迟与 `fail_after_bytes` 永久错误）：
  对象内短写（300 KiB 对象、37 字节容量、上千次短写）；成功后对端迟回
  （`LaggingByteSource` 以 1 KiB 分片 + 延迟慢读，位置最终对账一致）；
  永久写错（配额耗尽后 `Errno::EIO`）→ `WriteError`/围栏/`BrokenStreamError`/
  坏尾 `TruncatedFrameError` 精确属性/前 4 个完整对象不受影响/换流重发 seq 5..7 恰好一次。
- **真实管道**（`IO.pipe` + 后台读线程 + 真实 `MessagePack::Unpacker`）：
  `ShortWriteWriteWrapper` 强制写端短写、`SlowReadWrapper` 模拟迟回慢消费
  （36 条记录含 4×200 KiB 与 12×8 KiB）；写完整帧后注入 1 MiB 长度声明 + 1000 字节
  坏尾并关闭写端，读端在交付 2 个完整对象后抛 `TruncatedFrameError` 且位置精确；
  读端消费 3 条后关闭 → 写 4 MiB 对象得到真实 `Errno::EPIPE`，围栏后换新管道重发
  seq 4..6（含 4 MiB 对象），6 条记录完整重建。
- **内存**：`scripts/memory_check.rb` 经真实管道传送 32 MiB
  （默认 8192 条 × 4 KiB 负载，64 KiB 写分块），消费端逐条用真实解包器交付、
  校验字节数与 32 位校验和后立即丢弃，不累积全流。
  `scripts/measure_memory_rss.py` 用 `os.fork + os.wait4` 分别测量
  baseline 子进程（只加载库与构造对象）与 transfer 子进程的 `ru_maxrss`
  （macOS 单位为字节），差值即峰值额外内存。

本机实测（Ruby 3.3.12 / msgpack 1.8.7 / macOS arm64）：

- `scripts/verify_record_stream.rb`：**220/220 检查通过，退出码 0**。
- `spec/record_stream_spec.rb`：**12 examples, 0 failures**。
- 32 MiB 传送：baseline RSS ≈ 17.2–18.1 MiB，transfer 峰值 ≈ 23.0–24.0 MiB，
  **峰值额外 ≈ 5.7 MiB（< 12 MiB 预算）**，多次运行稳定。

说明：Ruby 对大量较大的瞬时字符串采用惰性 GC，若把内存脚本调成
`MC_PAYLOAD_KIB=128` 且不做 GC 提示，RSS 高水位会包含尚未回收的垃圾
（逐条 `GC.start` 后额外峰值回到约 1–2 MiB）；库本身始终只持有当前帧的
负载与分块缓冲，从不缓存整条 32 MiB 流。默认验收配置选用小记录粒度以在
无额外 GC 干预下取得充足裕量；大对象的短写/失败路径由功能与故障用例
（最高 4 MiB 单对象）覆盖。

## 7. 交付文件

- `lib/msgpack/record_stream.rb`：帧协议、`Writer`/`Reader`/`Session` 与错误层级。
- `lib/msgpack.rb`：末尾 `require "msgpack/record_stream"`，`require "msgpack"` 即可用。
- `spec/support/record_stream_fakes.rb`：有限容量 IO 替身、慢读/短写包装、读探针。
- `spec/record_stream_spec.rb`：RSpec 规格（与验收脚本同一判据）。
- `scripts/verify_record_stream.rb`：无外部测试框架依赖的 220 项验收脚本。
- `scripts/memory_check.rb`、`scripts/measure_memory_rss.py`：32 MiB 传输与 RSS 测量。
- `scripts/acceptance.sh`：一键运行上述全部检查。
