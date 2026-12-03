# 两条调查时间线合并前 · 时间戳可复算审阅清单（原型）

- 清单 schema：`timeline-merge-review/v1`
- 总体结论：**全部审阅项通过 ✅**
- 重开/重算命令：`.venv/bin/python -m timeline_merge.cli reopen --check`（在仓库根目录执行）
- 重新生成命令：`.venv/bin/python -m timeline_merge.cli build`
- 工具：Python 3.12.11 / dissect.util 0.1.dev106+g2ffbe74d7；入口 `dissect.util.ts.wintimestamp; dissect.util.ts.cocoatimestamp; dissect.util.plist.NSKeyedArchiver`
- 输入完整性：`evidence/evidence.json` sha256 `a332665222e9ba21…`；`evidence/nsdate_reference.plist` sha256 `0574c2f1c4c939e5…`（完整哈希见 `review/checklist.json`，重开时逐字段比对）

## 1. 采用的纪元与入口

| 键 | 纪元（UTC） | 相对 Unix 纪元偏移 | 原单位 | 库入口 |
| --- | --- | --- | --- | --- |
| `WINDOWS` | `1601-01-01T00:00:00Z` | 11644473600 s | 64 位无符号整数，单位为 100 纳秒 tick，自 1601-01-01 00:00:00 UTC 起算 | `dissect.util.ts.wintimestamp` |
| `COCOA` | `2001-01-01T00:00:00Z` | 978307200 s | IEEE-754 double 秒数（可含小数），自 2001-01-01 00:00:00 UTC 起算 | `dissect.util.ts.cocoatimestamp` |

说明：`datetime` 仍是界面层类型——本清单表格与每条记录的 `ui_datetime_iso` / `ui_display` 都直接来自库入口返回的 aware `datetime`；原型新增的是原值、纪元、转换残差与精度区间。

## 2. 逐记录证明（纪元 · 原值 · 转换精度）

| 记录 | 时间线 | 来源 | 格式 | 原值（原单位） | 界面 datetime（库入口，UTC） |
| --- | --- | --- | --- | --- | --- |
| `FT-A1` | `timeline_win` | Windows 事件日志导出（合成） | FILETIME（WINDOWS） | `134396496425000002` | `2026-11-20T12:00:42.500000Z` |
| `FT-A2` | `timeline_win` | Windows 事件日志导出（合成） | FILETIME（WINDOWS） | `134396496425000008` | `2026-11-20T12:00:42.500000Z` |
| `FT-C` | `timeline_win` | 采集工具导出的 Windows 时间线片段（合成） | FILETIME（WINDOWS） | `134396496000990000` | `2026-11-20T12:00:00.099000Z` |
| `FT-FAR` | `timeline_win` | 采集工具导出的 Windows 时间线片段（合成） | FILETIME（WINDOWS） | `134396495400000000` | `2026-11-20T11:59:00Z` |
| `FT-Z1` | `timeline_win` | 未附说明的 Windows 原始导出（合成） | FILETIME（WINDOWS） | `134396496071234561` | `2026-11-20T12:00:07.123456Z` |
| `FT-Z2` | `timeline_win` | 未附说明的 Windows 原始导出（合成） | FILETIME（WINDOWS） | `134396496071234569` | `2026-11-20T12:00:07.123456Z` |
| `NS-D` | `timeline_mac` | macOS 应用状态 NSKeyedArchiver plist（合成） | NSDATE（COCOA） | `816868800.1` | `2026-11-20T12:00:00.100000Z` |

### `FT-A1` — 同微秒 FILETIME 对中较早一条：微秒槽 K=13439649642500000，残差 2 ticks（200 ns）。

- 采用纪元：`1601-01-01T00:00:00Z`；入口：`dissect.util.ts.wintimestamp`；独立整数/分数复算与库入口一致：是
- 原值与原单位：`134396496425000002` / 100ns ticks since 1601-01-01T00:00:00Z
- 界面用 datetime：`2026-11-20 12:00:42.500000 UTC`（标准库 `datetime`，仍供界面使用）
- 转换精度：库返回 microsecond，wintimestamp 以 raw // 10 向下取整；原值原生分辨率 `100` ns（≈100.000 ns）；datetime 向下取整残差 `200` ns（≈200.000 ns；raw % 10 个 100ns tick，每个 tick 100 ns）
- 转换精度说明：原值保留 100ns 刻度；界面 datetime 只到微秒，同微秒内的 tick 差在界面上不可见。
- 来源精度：**来源资料未提供** → 跨源比较不构造区间。

### `FT-A2` — 同微秒 FILETIME 对中较晚一条：同一微秒槽 K，残差 8 ticks（800 ns）；与 FT-A1 的库 datetime 完全相同。

- 采用纪元：`1601-01-01T00:00:00Z`；入口：`dissect.util.ts.wintimestamp`；独立整数/分数复算与库入口一致：是
- 原值与原单位：`134396496425000008` / 100ns ticks since 1601-01-01T00:00:00Z
- 界面用 datetime：`2026-11-20 12:00:42.500000 UTC`（标准库 `datetime`，仍供界面使用）
- 转换精度：库返回 microsecond，wintimestamp 以 raw // 10 向下取整；原值原生分辨率 `100` ns（≈100.000 ns）；datetime 向下取整残差 `800` ns（≈800.000 ns；raw % 10 个 100ns tick，每个 tick 100 ns）
- 转换精度说明：原值保留 100ns 刻度；界面 datetime 只到微秒，同微秒内的 tick 差在界面上不可见。
- 来源精度：**来源资料未提供** → 跨源比较不构造区间。

### `FT-C` — 跨源精度重叠对的 Windows 侧：原值精确对应锚点 T0+99.000 ms；来源精度 ±2 ms，区间 [T0+97ms, T0+101ms]。

- 采用纪元：`1601-01-01T00:00:00Z`；入口：`dissect.util.ts.wintimestamp`；独立整数/分数复算与库入口一致：是
- 原值与原单位：`134396496000990000` / 100ns ticks since 1601-01-01T00:00:00Z
- 界面用 datetime：`2026-11-20 12:00:00.099000 UTC`（标准库 `datetime`，仍供界面使用）
- 转换精度：库返回 microsecond，wintimestamp 以 raw // 10 向下取整；原值原生分辨率 `100` ns（≈100.000 ns）；datetime 向下取整残差 `0` ns（≈0.000 ns；raw % 10 个 100ns tick，每个 tick 100 ns）
- 转换精度说明：原值保留 100ns 刻度；界面 datetime 只到微秒，同微秒内的 tick 差在界面上不可见。
- 来源精度区间（plus_minus）：`2026-11-20T12:00:00.097000Z` → `2026-11-20T12:00:00.101000Z`；依据：evidence/source_notes.md §2：采集通道与域控时钟同步，来源声明时间戳误差 ±2 ms。

### `FT-FAR` — 区间不相交对照：T0-60.000 s；±2 ms 区间与 NS-D 的 10ms 槽区间完全分离。

- 采用纪元：`1601-01-01T00:00:00Z`；入口：`dissect.util.ts.wintimestamp`；独立整数/分数复算与库入口一致：是
- 原值与原单位：`134396495400000000` / 100ns ticks since 1601-01-01T00:00:00Z
- 界面用 datetime：`2026-11-20 11:59:00.000000 UTC`（标准库 `datetime`，仍供界面使用）
- 转换精度：库返回 microsecond，wintimestamp 以 raw // 10 向下取整；原值原生分辨率 `100` ns（≈100.000 ns）；datetime 向下取整残差 `0` ns（≈0.000 ns；raw % 10 个 100ns tick，每个 tick 100 ns）
- 转换精度说明：原值保留 100ns 刻度；界面 datetime 只到微秒，同微秒内的 tick 差在界面上不可见。
- 来源精度区间（plus_minus）：`2026-11-20T11:58:59.998000Z` → `2026-11-20T11:59:00.002000Z`；依据：evidence/source_notes.md §2：采集通道与域控时钟同步，来源声明时间戳误差 ±2 ms。

### `FT-Z1` — 无精度来源同源对之一：界面时间 12:00:07.123456，残差 1 tick（100 ns）。

- 采用纪元：`1601-01-01T00:00:00Z`；入口：`dissect.util.ts.wintimestamp`；独立整数/分数复算与库入口一致：是
- 原值与原单位：`134396496071234561` / 100ns ticks since 1601-01-01T00:00:00Z
- 界面用 datetime：`2026-11-20 12:00:07.123456 UTC`（标准库 `datetime`，仍供界面使用）
- 转换精度：库返回 microsecond，wintimestamp 以 raw // 10 向下取整；原值原生分辨率 `100` ns（≈100.000 ns）；datetime 向下取整残差 `100` ns（≈100.000 ns；raw % 10 个 100ns tick，每个 tick 100 ns）
- 转换精度说明：原值保留 100ns 刻度；界面 datetime 只到微秒，同微秒内的 tick 差在界面上不可见。
- 来源精度：**来源资料未提供** → 跨源比较不构造区间。

### `FT-Z2` — 无精度来源同源对之二：与 FT-Z1 同一微秒 datetime，原值晚 8 ticks（800 ns）。

- 采用纪元：`1601-01-01T00:00:00Z`；入口：`dissect.util.ts.wintimestamp`；独立整数/分数复算与库入口一致：是
- 原值与原单位：`134396496071234569` / 100ns ticks since 1601-01-01T00:00:00Z
- 界面用 datetime：`2026-11-20 12:00:07.123456 UTC`（标准库 `datetime`，仍供界面使用）
- 转换精度：库返回 microsecond，wintimestamp 以 raw // 10 向下取整；原值原生分辨率 `100` ns（≈100.000 ns）；datetime 向下取整残差 `900` ns（≈900.000 ns；raw % 10 个 100ns tick，每个 tick 100 ns）
- 转换精度说明：原值保留 100ns 刻度；界面 datetime 只到微秒，同微秒内的 tick 差在界面上不可见。
- 来源精度：**来源资料未提供** → 跨源比较不构造区间。

### `NS-D` — 由 NSKeyedArchiver plist 的 UID 对象引用链取到的 NSDate：最近 double 位形对应 T0+100.0000238 ms；来源按 10 ms 向下取整，区间 [原值点, 原值点+10ms)。

- 采用纪元：`2001-01-01T00:00:00Z`；入口：`dissect.util.ts.cocoatimestamp`；独立整数/分数复算与库入口一致：是
- 原值与原单位：`816868800.1` / seconds (IEEE-754 double) since 2001-01-01T00:00:00Z
- 界面用 datetime：`2026-11-20 12:00:00.100000 UTC`（标准库 `datetime`，仍供界面使用）
- 转换精度：库返回 microsecond，cocoatimestamp 用精确有理数把 float*1e6 向下取整；原值原生分辨率 `1953125/16384` ns（≈119.209 ns）；datetime 向下取整残差 `390625/16384` ns（≈23.842 ns；double 精确位形相对微秒向下取整点的零头）
- 转换精度说明：NSDate 原值是 double；在 2026 年量级其 ULP 约 119 ns，库入口再向下取整到微秒。
- 来源精度区间（floor_cell）：`2026-11-20T12:00:00.100000Z` → `2026-11-20T12:00:00.110000Z`；依据：evidence/source_notes.md §4：应用每 10 ms 合并一次状态，NSDate 按写入时刻向下取整到 10 ms 槽位。
- 对象引用：`$top.root -> UID(1) TimelineEventRecord.EventDate -> UID(3) NSDate.NS.time`；夹具 `evidence/nsdate_reference.plist`

## 3. 审阅项与证明

- [x] **C1 同微秒却有先后的 FILETIME：同源原值判序** — 复算判定 `raw_order_proven`，核对通过：是
  - 待证结论：两条 FILETIME 经 wintimestamp 得到同一个微秒 datetime（2026-11-20T12:00:42.500000Z），界面无法区分；但原值相差 6 个 100ns tick（600 ns），同源记录先后可从原值判明：FT-A1 早于 FT-A2。
  - 原值：`FT-A1 = 134396496425000002` 100ns tick；`FT-A2 = 134396496425000008` 100ns tick
  - 原单位差：`6` 个编码单位 = `600` ns（≈600.000 ns）
  - 库 datetime（界面）：`2026-11-20T12:00:42.500000Z` vs `2026-11-20T12:00:42.500000Z`（微秒相同：是）
  - 判定：`raw_order_proven` → **FT-A1_before_FT-A2**
  - 规则：同源、同纪元、同单位的单调编码：直接比较原值；原值不同则编码时刻先后确定，与界面 datetime 是否截断到同一微秒无关。

- [x] **C2 来源精度重叠的跨源时间：只能给出相交区间** — 复算判定 `overlap_intersection_only`，核对通过：是
  - 待证结论：FT-C 的 ±2ms 区间 [T0+97ms, T0+101ms] 与 NS-D 的 10ms 向下取整区间 [T0+100.000024ms, T0+110.000024ms] 相交；标称点序为 FT-C 早约 1.000024 ms（精确差 1,000,023.84 ns），但重叠带内两种先后都可能，结论只能是相交区间 [T0+100.000024ms, T0+101.000ms]（宽约 999.976 µs）。
  - 标称点序：`FT-C_nominal_before_NS-D`（标称差 `16384390625/16384` ns = +1.000024 ms；仅为转换点值之差，不构成跨源定论）
  - FT-C 区间：
    - 精度区间（plus_minus）：`2026-11-20T12:00:00.097000Z` → `2026-11-20T12:00:00.101000Z`（精确 ns：`1795176000097000000` / `1795176000101000000`）
    - 精度依据：evidence/source_notes.md §2：采集通道与域控时钟同步，来源声明时间戳误差 ±2 ms。
  - NS-D 区间：
    - 精度区间（floor_cell）：`2026-11-20T12:00:00.100000Z` → `2026-11-20T12:00:00.110000Z`（精确 ns：`29412163585638400390625/16384` / `29412163585802240390625/16384`）
    - 精度依据：evidence/source_notes.md §4：应用每 10 ms 合并一次状态，NSDate 按写入时刻向下取整到 10 ms 槽位。
  - 相交区间：`2026-11-20T12:00:00.100000Z` → `2026-11-20T12:00:00.101000Z`（精确 ns `29412163585638400390625/16384` → `1795176000101000000`，宽 `16383609375/16384` ns；999.976 微秒（精确分数见 lo_ns/hi_ns））
  - 结论：**跨源先后不可判，只能给出相交区间**；两个来源的精度区间相交：任一记录的真实时刻都可能落在交叠带内，跨源先后不可判；合并时只能采用相交区间作为共同时间约束。

- [x] **C3 跨源精度区间不相交：可定序对照** — 复算判定 `ordered_a_before_b_disjoint`，核对通过：是
  - 待证结论：FT-FAR 的 ±2ms 区间为 [2026-11-20T11:58:59.998Z, 2026-11-20T11:59:00.002Z]，NS-D 区间从 2026-11-20T12:00:00.100000Z 开始，二者不相交；跨源先后可判：FT-FAR 早于 NS-D，区间间隔下界约 60.098 秒（60,098,000,023.84 ns）。
  - 标称点序：`FT-FAR_nominal_before_NS-D`（标称差 `984678400390625/16384` ns = +60100.000024 ms；仅为转换点值之差，不构成跨源定论）
  - FT-FAR 区间：
    - 精度区间（plus_minus）：`2026-11-20T11:58:59.998000Z` → `2026-11-20T11:59:00.002000Z`（精确 ns：`1795175939998000000` / `1795175940002000000`）
    - 精度依据：evidence/source_notes.md §2：采集通道与域控时钟同步，来源声明时间戳误差 ±2 ms。
  - NS-D 区间：
    - 精度区间（floor_cell）：`2026-11-20T12:00:00.100000Z` → `2026-11-20T12:00:00.110000Z`（精确 ns：`29412163585638400390625/16384` / `29412163585802240390625/16384`）
    - 精度依据：evidence/source_notes.md §4：应用每 10 ms 合并一次状态，NSDate 按写入时刻向下取整到 10 ms 槽位。
  - 不相交间隔下界：`984645632390625/16384` ns（60.098000 s（60098.000 ms））
  - 区间位置：2026-11-20T11:59:00.002000Z < 2026-11-20T12:00:00.100000Z
  - 结论：**跨源先后可判**（`ordered_a_before_b_disjoint`）；两个精度区间不相交且 A 完全在 B 之前：跨源先后可判，间隔下界为 gap_ns。

- [x] **C4 由对象引用取到的 NSDate：引用链与原值可重放** — 复算判定 `nsdate_reference_verified`，核对通过：是
  - 待证结论：evidence/nsdate_reference.plist 是 NSKeyedArchiver 二进制 plist：$top.root 为 UID(1)，对象 1（TimelineEventRecord）的 EventDate 为 UID(3)，对象 3（NSDate）的 NS.time=816868800.1。经 dissect.util.plist.NSKeyedArchiver 解析到的 datetime 与 cocoatimestamp 独立复算一致。
  - 引用链（重放自 plist 与 `NSKeyedArchiver`）：
    - 0: `$top.root` = UID(1) → $objects[1]；顶层 root 是 UID 对象引用
    - 1: `$objects[1].EventDate` = UID(3) → $objects[3]；事件记录的 EventDate 字段是 UID 引用
    - 2: `$objects[3].$class` = UID(4) → $objects[4]；类对象 $classname='NSDate'
    - 3: `$objects[3].NS.time` = — → raw double；NSDate 原值 NS.time = 816868800.1（Cocoa 秒，纪元 2001-01-01 UTC）
  - plist 中 `NS.time = 816868800.1`；证据 JSON 原值 `816868800.1`；原值一致：是
  - 库入口解析 datetime：`2026-11-20T12:00:00.100000Z`；独立复算：`2026-11-20T12:00:00.100000Z`；一致：是
  - 解析路径：NSKeyedArchiver -> parse_nsdate -> dissect.util.ts.cocoatimestamp；类名 `NSDate`，记录号 `MAC-NSDATE-01`；整链验证：**是**

- [x] **C5 来源资料未提供精度时仍可保留的判断** — 复算判定 `same=raw_order_proven; cross=undecidable_precision_missing`，核对通过：是
  - 待证结论：SRC-WIN-RAW 没有任何精度说明：FT-Z1/FT-Z2 仍可按 FILETIME 原值判同源先后（差 8 ticks = 800 ns，界面同微秒）；但 FT-Z1 与 NS-D 的跨源比较缺少 FT-Z1 的不确定区间，引擎只能给出标称点序（FT-Z1 标称晚约 7.023s），不能给相交区间，也不能把跨源先后写成定论。
  - 同源子检查 FT-Z1 ↔ FT-Z2（双方均无来源精度）：
    - 原值 `134396496071234561` vs `134396496071234569`，差 `800` ns；界面 datetime 相同：是
    - 判定：`raw_order_proven` → **FT-Z1_before_FT-Z2**（精度缺失不影响同源原值判序）
  - 跨源子检查 FT-Z1 ↔ NS-D：
    - FT-Z1 区间：未提供
    - NS-D 区间：2026-11-20T12:00:00.100000Z → 2026-11-20T12:00:00.110000Z
    - 标称点序：`NS-D_nominal_before_FT-Z1`（-7023.456076 ms）；判定：`undecidable_precision_missing`
    - 结论：无精度一方使跨源比较降级为标称点序；可保留的判断见第 5 节。

## 4. 判序规则（合并两条时间线前的口径）

- **同源、同纪元、同单位**：直接比较原值（FILETIME 整数 tick；NSDate double 用精确分数）。原值不同则编码时刻先后确定，即使库 `datetime` 被截断到同一微秒（C1、C5 同源子检查）。原值完全相等时只能记为 `raw_equal_indistinguishable`。
- **跨源且双方都有来源精度区间**：把每条记录映射到 UTC 轴上的不确定区间后比较——区间相交 → `overlap_intersection_only`，先后不可判，合并只能采用相交区间（C2）；区间不相交 → 可按区间位置定序，并给出间隔下界（C3）。
- **跨源但任一方缺少精度**：不臆造误差带，输出 `undecidable_precision_missing`，只保留库转换的标称点序供人工复核（C5 跨源子检查）。
- **界面层不变**：所有展示仍使用 `wintimestamp` / `cocoatimestamp` 返回的 aware `datetime`；原值、残差与区间只服务于合并判定与审计，不替换界面数据。

## 5. 来源资料未提供精度时可保留的判断

1. **纪元与换算可复算**：采用哪个纪元、原值是什么、原单位是什么，全部冻结在 `evidence/evidence.json` 与本清单 JSON 中，任何人重跑 `reopen` 都得到同一结果。
2. **转换精度可审计**：库 `datetime` 的微秒向下取整丢弃了多少原值残差（如 FILETIME 的 `raw % 10` 个 100ns tick、NSDate double 的 ULP 与取整残差）有精确记录。
3. **同源先后仍可判**：只要来源是同一单调编码（同一格式/纪元/单位），原值大小就是编码时刻顺序；C1 与 C5 两对同微秒 FILETIME 都证明了这一点——即便来源资料完全没有精度声明。
4. **跨源只保留标称点序**：没有精度/时钟误差边界时，不能证明跨源先后，也不能给出相交区间；标称顺序应标注“未经精度约束”，不得在合并结果中写成确定先后。
5. **格式原生分辨率只是编码下限**：FILETIME 的 100ns、NSDate double 在该量级约 119ns ULP 是格式位形分辨率，不等于来源的真实精度；不能拿它替代来源精度声明。
6. **补救路径**：取得时钟同步、时区、量化方式或同一事件的跨源锚点后，补登精度规格并重跑 `build` + `reopen --check`，清单结论随之更新且新旧 JSON 可逐字段比对。

## 6. 复算与审阅操作

```sh
# 1) （可选）从 evidence.json 的 NS-D 原值重新生成二进制 NSKeyedArchiver 夹具
.venv/bin/python scripts/make_nsdate_fixture.py
# 2) 生成审阅清单（review/checklist.json + review/checklist.md）
.venv/bin/python -m timeline_merge.cli build
# 3) 重开清单：从证据与 plist 重算并与已存 JSON 逐字段比对
.venv/bin/python -m timeline_merge.cli reopen --check
# 4) 界面层 datetime 视图（库入口返回值）
.venv/bin/python -m timeline_merge.cli ui
# 5) 库自带的 NSKeyedArchiver 转储也可直接核对对象引用
.venv/bin/dump-nskeyedarchiver evidence/nsdate_reference.plist
```

## 7. 人工复核签认

- [ ] 已核对 `evidence/source_notes.md` 的精度声明与 `evidence/evidence.json` 一致
- [ ] 已重跑 `reopen --check` 且退出码为 0
- [ ] 已确认 C2 相交区间被采纳为跨源合并约束、未强行排序
- [ ] 审阅人：______________ 日期：______________
