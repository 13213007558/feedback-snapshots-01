# 时间字段取证回归：同名时间的来源、精度与先后

本文件是任务 FB-20261205-WORK-57302 的取证交付说明，配套回归测试为
[`tests/test_forensic_time.py`](../tests/test_forensic_time.py)。回归在固定时钟下构造两条本地
`LogRecord`，每条都携带一个与公开时间名 `asctime` 同名的业务附带时间，分别走
**默认 `asctime` 格式路径**与**自定义 `datefmt` 格式路径**，把“实际保留了哪份时间、
经历了什么精度变换、成品还能支撑哪些先后判断、来源缺失时如何表达”全部锁定为可执行断言。

- 运行回归：`TZ=UTC .venv/bin/python -m pytest tests/test_forensic_time.py -v`
- 环境约定：与任务基线一致使用 `TZ=UTC`（测试内还有 autouse fixture 钉住 `TZ=UTC` 并
  `time.tzset()`，因此在任意时区的机器上默认路径输出都可复现）。
- 相关库文档：[`docs/time.md`](time.md)（`timestamp` 与 `asctime` 两条时间路径的官方契约）。

## 1. 取证问题

调查报告从 JSON 日志读取时间时，会遇到两类同名/同值陷阱：

1. **同名字段**：业务系统在附加字段里放了一个名为 `asctime` 的业务时间，而格式化路径的
   公开时间字段也叫 `asctime`。两者在 `LogRecord.__dict__` / 输出 JSON 中共用一个键，
   成品只可能保留其中一份。
2. **相同显示值**：两条记录的原始创建时刻（或业务时间）并不相同，但经过精度截断后渲染成
   完全相同的字符串。把“显示相同”当作“事件同时发生”是取证错误。

难度复核给出的反例正是：两个 JSON 时间显示相同，而固定创建时刻与业务时间都不同，
取证不能把显示相同当作事件同时。

## 2. 固定时钟下的两条本地记录

所有时间均为 UTC。两条记录的**创建时钟顺序**与**业务附带时间顺序故意相反**，
以便检验成品到底能为哪一种顺序作证。

| 记录 | 记录创建时钟 `record.created`（原始微秒精度） | `record.msecs` | 业务附带字段 `extra/asctime`（与公开时间同名） | 业务时间相对顺序 |
| --- | --- | --- | --- | --- |
| R-A `incident-a` | `2026-12-05T10:00:00.123456Z`（epoch ≈ `1796464800.123456`） | `123` | `2026-12-05T10:00:00.987654+00:00` | 较晚（B-A） |
| R-B `incident-b` | `2026-12-05T10:00:00.900100Z`（epoch ≈ `1796464800.900100`） | `900` | `2026-12-05T10:00:00.050000+00:00` | 较早（B-B） |

原始顺序关系（测试 `test_fixture_clocks_and_business_times_have_reversed_order` 锁定）：

- 创建时钟：C-A `<` C-B，相差 `0.776644` 秒（R-A 先被记录创建）。
- 业务时间：B-B `<` B-A，相差 `0.937654` 秒（R-B 的业务事件反而更早）。
- 两组来源对“两条记录谁先发生”给出**相反**答案。

记录通过 `logging.makeLogRecord({...})` 构造并显式钉住 `created`/`msecs`，再把业务
`datetime` 直接注入 `record.__dict__["asctime"]`。这对应 JSON 日志取证中真实的碰撞入口：
传输解码、导入的 JSON 字典、或绕过 logger API 组装的记录。注意标准库
`Logger.makeRecord` 明确禁止 `extra={"asctime": ...}`（抛 `KeyError: Attempt to overwrite
'asctime' in LogRecord`，回归 `test_logger_extra_rejects_the_public_time_name` 锁定），
所以走 `logger.info(..., extra=...)` 的 Python 生产者根本无法附加同名 `asctime`；
成品里出现同名业务 `asctime`，本身就是“记录并非经标准 logger extra 路径产生”的来源线索。

可复现本报告全部产物的最小脚本（与回归同一组常量）：

```python
import datetime as dt
import logging
import time

from pythonjsonlogger.json import JsonFormatter

UTC = dt.timezone.utc
CLOCK_A = dt.datetime(2026, 12, 5, 10, 0, 0, 123_456, tzinfo=UTC)
CLOCK_B = dt.datetime(2026, 12, 5, 10, 0, 0, 900_100, tzinfo=UTC)
BIZ_A = dt.datetime(2026, 12, 5, 10, 0, 0, 987_654, tzinfo=UTC)
BIZ_B = dt.datetime(2026, 12, 5, 10, 0, 0, 50_000, tzinfo=UTC)


def make_record(label, clock, msecs, business):
    record = logging.makeLogRecord(
        {
            "name": f"forensic.{label}",
            "msg": f"incident-{label}",
            "args": (),
            "created": clock.timestamp(),
            "msecs": float(msecs),
        }
    )
    # 业务附带字段与公开时间名相同。
    record.__dict__["asctime"] = business
    return record


default_formatter = JsonFormatter("%(asctime)s %(message)s")
custom_formatter = JsonFormatter("%(asctime)s %(message)s", datefmt="%Y-%m-%dT%H:%M:%SZ")
custom_formatter.converter = time.gmtime

for label, clock, msecs, biz in [("a", CLOCK_A, 123, BIZ_A), ("b", CLOCK_B, 900, BIZ_B)]:
    print(default_formatter.format(make_record(label, clock, msecs, biz)))
for label, clock, msecs, biz in [("a", CLOCK_A, 123, BIZ_A), ("b", CLOCK_B, 900, BIZ_B)]:
    print(custom_formatter.format(make_record(label, clock, msecs, biz)))

print(JsonFormatter().format(make_record("a", CLOCK_A, 123, BIZ_A)))
print(JsonFormatter("%(message)s %(timestamp)s").format(make_record("a", CLOCK_A, 123, None)))
```

## 3. 两条格式路径

- **默认路径** `JsonFormatter("%(asctime)s %(message)s")`：不传 `datefmt`，也不改
  `converter`。此时 `logging.Formatter.formatTime` 使用默认格式 `%Y-%m-%d %H:%M:%S`
  并自动追加 `,<msecs 三位>` 毫秒后缀；`converter` 为 `time.localtime`（本环境 `TZ=UTC`，
  故与 UTC 一致）。这是库文档记载的默认 `asctime` 表示，精度为**毫秒（截断）**。
- **自定义路径** `JsonFormatter("%(asctime)s %(message)s", datefmt="%Y-%m-%dT%H:%M:%SZ")`
  并设置 `formatter.converter = time.gmtime`：与 [`docs/time.md`](time.md) 的 UTC 自定义
  示例同一配方。`datefmt` 走 `time.strftime`（不支持 `%f`），且一旦提供 `datefmt` 就会
  替换默认格式、**不再追加毫秒后缀**，精度降为**整秒（截断）**。

## 4. 实际 JSON 与原始时钟对照

以下六行均为上述脚本/回归在固定时钟下的**真实 stdout / 序列化结果**，并被
`tests/test_forensic_time.py` 中的精确快照断言与报告同步断言逐字核对。

### 4.1 默认格式：保留创建时钟，微秒被截成毫秒

R-A（原始创建 `.123456`，业务同名时间 `.987654`）：

```json
{"asctime": "2026-12-05 10:00:00,123", "message": "incident-a"}
```

R-B（原始创建 `.900100`，业务同名时间 `.050000`）：

```json
{"asctime": "2026-12-05 10:00:00,900", "message": "incident-b"}
```

对照结论：成品里的 `asctime` 分别是 C-A/C-B 经默认格式变换后的结果（`,123` / `,900`），
**不是**业务附件 B-A/B-B（`.987654` / `.050000` 从未出现在 JSON 中）。

### 4.2 自定义格式：精度降到整秒，两条不同时钟显示相同

R-A：

```json
{"asctime": "2026-12-05T10:00:00Z", "message": "incident-a"}
```

R-B：

```json
{"asctime": "2026-12-05T10:00:00Z", "message": "incident-b"}
```

对照结论：C-A 与 C-B 相差 `0.776644` 秒、业务时间甚至反向排列，但成品两个 `asctime`
逐字相同。相同显示只证明二者落在同一个 UTC 秒桶 `[2026-12-05T10:00:00Z,
2026-12-05T10:00:01Z)`，**不能证明同时发生，也不能据此排序**。

### 4.3 缺少时间来源时的两种真实成品表达

裸 `JsonFormatter()` 的默认 `fmt` 只有 `%(message)s`；`asctime` 属于保留属性且不是
必需字段，注入的同名业务值在 extra 合并时被跳过，成品**完全没有时间键**：

```json
{"message": "incident-a"}
```

在 `fmt` 中引用 `%(timestamp)s` 但没有开启 `timestamp=True`、记录上也没有该值时，
必需字段取到 `None`，成品给出**显式 null**（与 `docs/time.md` 的契约一致）：

```json
{"message": "incident-a", "timestamp": null}
```

## 5. 实际保留了哪份时间：代码路径核对

回归通过“精确快照 + 格式化后回读记录属性”锁定根因，机制如下（对应当前源码）：

1. `src/pythonjsonlogger/core.py:278`：只要 `asctime` 在解析出的必需字段中，
   `BaseJsonFormatter.format` 就执行 `record.asctime = self.formatTime(record, self.datefmt)`。
   `formatTime` 的输入是 `record.created`（记录创建时钟）与 `record.msecs`，
   因此这一步**用创建时钟的格式化字符串覆盖了同名业务附件对象**。
2. `src/pythonjsonlogger/core.py:383`：`add_fields` 按必需字段把
   `record.__dict__.get("asctime")` 写入 `log_data["asctime"]`，此时拿到的已是上一步的
   创建时钟字符串。
3. `src/pythonjsonlogger/core.py:102` 的 `merge_record_extra` 对保留键直接 `continue`；
   而 `asctime` 在 `src/pythonjsonlogger/core.py:26` 的 `RESERVED_ATTRS` 中，
   且 `src/pythonjsonlogger/core.py:246`-`src/pythonjsonlogger/core.py:247` 把必需字段与
   全部保留属性并入 `_skip_fields`，所以即使没有被覆盖，同名 extra 也不会再以 `asctime`
   键合并进成品。
4. 结论：在 `%(asctime)s` 路径上，成品 `asctime` 的唯一来源是**记录创建时钟**；
   业务同名时间在该配置下不保留、不可从成品恢复。回归还断言格式化后
   `record.__dict__["asctime"]` 等于成品字符串，直接证明覆盖发生点。
5. 另一条时间路径 `timestamp=True`（`src/pythonjsonlogger/core.py:397`）写入的是
   `datetime.fromtimestamp(record.created, tz=timezone.utc)`，经
   `src/pythonjsonlogger/defaults.py:138` 的 `isoformat()` 输出带微秒的 UTC ISO 串；
   它同样只来自创建时钟。若用 `timestamp="asctime"` 复用同名输出键，生成的 datetime
   还会覆盖前面的 `asctime` 字符串（`docs/time.md` 已记载该覆盖顺序）。

取证注意：**成品字符串本身不带来源标记**。“`asctime` 来自创建时钟”是格式化契约 +
固定夹具/采集元数据共同支撑的结论；面对来源未知的外部 JSON 日志，同名时间究竟是创建
时钟还是业务时间，不能只看键名，必须结合生产方与采集链路。

## 6. 精度变换核对

两条路径都只有**截断**、没有四舍五入：

| 原始值（微秒） | 变换环节 | 成品 | 丢失的尾部 |
| --- | --- | --- | --- |
| C-A `.123456` | `LogRecord.msecs = int(小数秒 * 1000)` 取整 + 默认 `,%03d` 后缀 | `...,10:00:00,123` | `456` 微秒（落入 `[.123000, .124000)` 桶） |
| C-B `.900100` | 同上 | `...,10:00:00,900` | `100` 微秒（落入 `[.900000, .901000)` 桶） |
| C-A `.123456` | 自定义 `datefmt` 仅到秒，`time.strftime` 无小数 | `2026-12-05T10:00:00Z` | 全部小数秒 |
| C-B `.900100` | 同上 | `2026-12-05T10:00:00Z` | 全部小数秒 |

回归用正则 `^...,(?P<milli>\d{3})$` 与 `clock.microsecond // 1000` 逐行核对毫秒截断，
并用整秒正则核对自定义路径不含任何小数分量。

## 7. 从成品还能判断哪些先后关系

| 成品列 | 观测 | 可以判定的先后 | 不能判定的内容 |
| --- | --- | --- | --- |
| 默认格式列 | `,123` 与 `,900` 不同且字典序/时间序一致 | R-A 的创建时刻早于 R-B；两个毫秒桶 `[.123,.124)` 与 `[.900,.901)` 不相交，**毫秒级严格顺序稳健** | 微秒级先后；业务时间 B-B<B-A 的反向顺序（业务值未保留） |
| 自定义格式列 | 两行均为 `2026-12-05T10:00:00Z` | 两条创建时刻同属一个 UTC 秒桶 | R-A/R-B 的两两先后；不能把同显当作同时（实际差 776.644 ms） |
| 跨格式比较 | 字符串语法不同（`yyyy-mm-dd HH:MM:SS,mmm` vs ISO `...Z`） | 各自按对应格式解析、并确认同一 `created` 契约后可对齐 | 直接对字符串做字典序比较没有意义 |
| 业务时间来源 | 六个成品中均无 B-A/B-B | 无 | 业务事件顺序只能从原始附件/上游系统取证，不能从这份 JSON 成品得出 |

回归中的 `asctime_order()` 把一列渲染值分类为 `strict-order` / `equal-display` /
`not-comparable`，`test_forensic_ledger_locks_attribution_precision_and_ordering`
断言默认列为 `strict-order`、自定义列为 `equal-display`，并断言业务反向顺序在所有成品
JSON 中都不可见。

## 8. 缺少来源时应该怎样表达

调查报告对时间证据应采用“值 + 来源 + 精度 + 排序范围”的结构化表达，而不是只抄一个
字符串：

- **成品没有时间键**（如 §4.3 裸 `JsonFormatter()`）：记为 `raw=null`、
  `source="missing"`（时间未输出/未保留），并写明是格式化配置不含时间字段还是被保留
  属性机制跳过。**不得**用报告生成时间、文件修改时间、epoch 0 或同文件其他同名字段
  顶替。
- **字段存在但值为 `null`**（如 `%(timestamp)s` 未供给）：表达为
  `value=null, source="unprovided"`；`null` 是“无值”，不是 `1970-01-01`。
- **同名冲突且生产路径未知**：标注 `source="unknown"` / `不可判定`，原样保留字符串与
  精度，排序结论只声明到该精度桶；必要时向日志生产方或采集链路核实记录是如何组装的
  （是否经 `makeLogRecord`/socket 传输/其他语言运行时）。
- **来源可由格式化契约确定**（本回归场景）：可标注 `source="record.created"` 与
  `source_basis="python-json-logger asctime path"`，并注明精度变换与截断方向。

推荐的取证台账表达（示例，非格式化器输出）：

```json
{
  "field": "asctime",
  "raw": "2026-12-05 10:00:00,123",
  "value_utc": "2026-12-05T10:00:00.123000Z",
  "source": "record.created",
  "source_basis": "python-json-logger JsonFormatter %(asctime)s -> logging.Formatter.formatTime(record.created)",
  "precision": "millisecond-truncated (microseconds floor to 3 digits)",
  "ordering_scope": "strict order against sibling values in the same format column; each value is a truncation bucket",
  "business_same_name_field": "not retained by the formatter"
}
```

来源缺失时的对应表达：

```json
{
  "field": "asctime",
  "raw": null,
  "source": "missing",
  "note": "finished JSON has no time key; no time ordering claim is supported"
}
```

## 9. 回归覆盖清单

`tests/test_forensic_time.py` 共 11 个测试（含参数化展开），不依赖 `freezegun` 等第三方
时钟库，仅用标准库固定 `created` 时钟，可在任务的最小 `.feedback` 环境（pytest +
可编辑安装的包）直接运行：

- `test_fixture_clocks_and_business_times_have_reversed_order`：锁定场景常量与反向顺序。
- `test_default_format_retains_creation_clock_with_truncated_millis`（2 参数）：默认路径
  精确 JSON、来源归属、微秒→毫秒截断、覆盖根因回读。
- `test_custom_format_truncates_fractional_seconds`（2 参数）：自定义路径精确 JSON 与
  整秒精度。
- `test_custom_second_precision_collapses_two_distinct_clocks`：同显反例。
- `test_forensic_ledger_locks_attribution_precision_and_ordering`：四件产物矩阵 + 排序
  结论 + 业务时间不可见。
- `test_logger_extra_rejects_the_public_time_name`：标准库同名 `asctime` extra 防护契约。
- `test_missing_time_field_is_absent_from_message_only_output`：无时间键表达。
- `test_requested_but_unprovided_timestamp_is_explicit_null`：显式 null 表达。
- `test_forensic_report_contains_verified_artifacts_and_guidance`：本报告引用的六行真实
  JSON 与关键表述与测试常量保持同步。
