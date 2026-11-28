# 用 h2 接收端真实事件重建事故归因口径

网关流水的两个原始错误：

1. 把 HTTP/2 的 1XX 临时响应（`InformationalResponseReceived`，例如 `103`）记成了流的最终提交。
2. 连接级关闭（`ConnectionTerminated` / GOAWAY）覆盖了各条流各自的完成记录，把多个不同的流结论压成一个“连接关闭”结论。

本示例只依据 h2 接收端实际抛出的流级事件归因，连接关闭绝不用于推断单条流的业务结论。

## 各事件提供的证据

| h2 事件 | 归因含义 |
| --- | --- |
| `InformationalResponseReceived` | 仅证明出现了 1XX 临时头，不计最终状态码 |
| `ResponseReceived` | 证明最终头块，记录最终 `:status` |
| `DataReceived` | 证明响应体数据（帧数、字节数） |
| `TrailersReceived` | 证明尾部 |
| `StreamEnded` | 证明对端优雅结束（独立事件，或挂在头/数据事件的 `stream_ended` 上） |
| `StreamReset` | 证明对端 `RST_STREAM` |
| `ConnectionTerminated` | 仅证明连接级 GOAWAY，不决定任何流的业务结论 |

一次 `receive_data` 可能同时返回多个事件。同帧的终止信号会同时以“挂在头/数据事件上的 `stream_ended`”和“独立 `StreamEnded`”两种形态出现，二者是同一个对象，只计一次。

## 结论口径（`Outcome`）

- `COMPLETED`：观察到优雅结束且有最终头。
- `RESET_BY_PEER`：观察到对端 `RST_STREAM`。
- `PROVISIONAL_ONLY`：连接仍开放时，只观察到临时头的进行中状态。
- `UNKNOWN`：缺少流级终止信号。连接结束后仍停在临时头的流归为此类，而不是从 GOAWAY 推断成败。

去重规则：同一次真实 `receive_data` 内的重复终止信号计入 `duplicate_terminations_ignored`；整批事件被重复投递（网关重放）时保持幂等，不新增计数、不覆盖首个结论。

## 两条可重放的纯内存合法帧时间线

帧全部由真实的服务端 `H2Connection` 产生，没有手写字节，均为合法 HTTP/2 帧序列。

- `build_reset_timeline()`：流 1 经 `103 → 200 → DATA → 尾部(END_STREAM)` 完整结束；流 3 只有 `103` 后收到 `RST_STREAM`；最后 GOAWAY 只记录连接结束。
- `build_goaway_timeline()`：流 1 经 `103 → 200 → DATA(END_STREAM)` 结束；流 3 只有 `103`，随后 GOAWAY 不带任何流级终止帧，流 3 结论保持 `UNKNOWN`。

两条时间线都交错了两个带临时头的流。

## 两种合法接收切分（`ReceiveSplit`）

- `FRAME_BY_FRAME`：每条记录的发送各调用一次 `receive_data`。
- `COALESCED`：所有帧拼成一次 `receive_data`，单次返回多个事件。

两种切分产出的事件类型序列完全一致，归因结论、存疑流和去重判定也完全一致。

## 运行

```sh
# 交互式对比演示（纠正后的引擎 vs 旧网关）
PYTHONPATH=examples .venv/bin/python -m h2_incident_attribution.replay_demo

# 测试
.venv/bin/python -m pytest -q -o addopts= tests/test_incident_attribution.py
```
