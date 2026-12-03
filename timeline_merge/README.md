# 两条调查时间线合并前的可复算原型（dissect.util NSDate / FILETIME）

本目录是“合并两条调查时间线”之前的一个**可复算原型**：用 `dissect.util`
的时间入口把两条时间线上的原始时间字面值映射到同一 UTC 轴，保存采用的
纪元、原值与转换精度，并用来源精度区间决定“能否判序”。

- FILETIME 入口：`dissect.util.ts.wintimestamp`
  （纪元 `1601-01-01T00:00:00Z`，原值为 100 ns tick 整数）
- NSDate 入口：`dissect.util.ts.cocoatimestamp`
  （纪元 `2001-01-01T00:00:00Z`，原值为 Cocoa 秒 double；
  在 NSKeyedArchiver 中由 `dissect.util.plist.NSKeyedArchiver` →
  `parse_nsdate` 对 `NS.time` 调用同一入口）
- 界面层**继续使用**这两个入口返回的标准库 `datetime`（见
  `python -m timeline_merge.cli ui` 与清单中的 `ui_datetime_iso`）。
  原型不替换、不包装界面的 datetime 用法，只在其外补充审计与判定层。

## 目录与产物

| 路径 | 作用 |
| --- | --- |
| `evidence/evidence.json` | 冻结的案例数据：纪元、来源与精度声明、7 条记录的原值/原单位、5 个审阅项及期望判定 |
| `evidence/source_notes.md` | 模拟的来源资料（精度声明出处；含一份“完全没有精度说明”的来源） |
| `evidence/nsdate_reference.plist` | 二进制 NSKeyedArchiver 夹具，NSDate 经 `$top.root → UID(1) → EventDate → UID(3) → NS.time` 取得 |
| `scripts/make_nsdate_fixture.py` | 从 `evidence.json` 的 `NS-D` 原值重新生成上述 plist |
| `timeline_merge/engine.py` | 库入口转换 + 整数/`Fraction` 独立复算、转换残差、精度区间、判序与相交、引用链解析、报告生成 |
| `timeline_merge/checklist.py` | 清单 JSON/Markdown 渲染、`reopen` 逐字段重算比对 |
| `timeline_merge/cli.py` | `build` / `reopen --check` / `ui` 三个命令 |
| `review/checklist.json` | 存入的证明（机器可读，含全部纪元、原值、原单位、精度、区间、判定、输入哈希、工具版本） |
| `review/checklist.md` | 小型审阅清单（人读，带勾选框与人工签认栏） |
| `tests/test_timeline_merge_prototype.py` | 端到端复算与判定测试 |

## 复算步骤

```sh
# 仓库根目录（.venv 已以可编辑方式安装 dissect.util）
.venv/bin/python scripts/make_nsdate_fixture.py   # 可选：重建 plist 夹具
.venv/bin/python -m timeline_merge.cli build      # 生成 review/checklist.{json,md}
.venv/bin/python -m timeline_merge.cli reopen --check   # 重开清单并重算比对，不一致退出码 1
.venv/bin/python -m timeline_merge.cli ui         # 查看界面层 datetime 视图
.venv/bin/pytest -q tests/test_timeline_merge_prototype.py
```

`reopen` 会重新执行全部转换与判定，并把新报告与 `review/checklist.json`
做递归逐字段比较；任何原值、纪元、精度规则或结论被改动都会被发现。
清单 JSON 还记录了两个输入文件的 SHA-256 与 Python / dissect.util 版本。

## 案例安排（对应任务的三个规定动作）

1. **一对同微秒却有先后的 FILETIME（审阅项 C1，同源）**
   - `FT-A1=134396496425000002`、`FT-A2=134396496425000008`。
   - `wintimestamp` 都得到 `2026-11-20T12:00:42.500000Z`（库内 `raw//10`
     向下取整到微秒），界面上完全相同。
   - 原值相差 6 个 tick = **600 ns**（残差分别为 200 ns / 800 ns），
     同源先后可由原值判明：`FT-A1 早于 FT-A2`。
2. **一对来源精度重叠的时间（审阅项 C2，跨源）**
   - Windows 侧 `FT-C=134396496000990000`（精确点 `T0+99.000 ms`），
     来源声明 ±2 ms → 区间 `[T0+97ms, T0+101ms]`。
   - macOS 侧 `NS-D=816868800.1`（Cocoa double，精确位形
     `T0+100.00002384…ms`），来源声明 10 ms 向下取整槽 →
     区间 `[T0+100.000024ms, T0+110.000024ms)`。
   - 两区间相交于 `[T0+100.000024ms, T0+101.000ms]`（宽约 999.976 µs）。
     标称点序是 FT-C 早约 1.000 ms，但重叠带内两种先后都可能，
     **跨源只能给出相交区间，不能定先后**。
   - 另设 C3 对照：`FT-FAR`（`T0-60s`，±2 ms）与 NS-D 区间不相交，
     跨源可判 `FT-FAR 早于 NS-D`，间隔下界约 60.098 s。
3. **一条由对象引用取到的 NSDate（审阅项 C4）**
   - 从二进制 NSKeyedArchiver plist 的 UID 引用链解析，
     `NSKeyedArchiver(root).EventDate` 即经 `cocoatimestamp` 得到的
     `2026-11-20T12:00:00.100000Z`；引擎同时裸走 `$objects` 图记录
     每一跳与 `NS.time` 原值，断言与 `evidence.json` 一致。
4. **来源未提供精度（审阅项 C5）**
   - `SRC-WIN-RAW` 无任何精度说明：`FT-Z1/FT-Z2` 仍靠原值判出
     同源先后（差 800 ns，界面同微秒）；`FT-Z1` 与 `NS-D` 的跨源比较
     因一方无区间而降级为 `undecidable_precision_missing`，只保留标称点序。

## 精度模型与判定口径

时间轴统一为“自 Unix 纪元起的纳秒”，内部用 `Fraction` 保持精确
（NSDate double 的位形值含 2 的幂分母），展示时再按与库一致的
微秒向下取整渲染 ISO 字符串。

- **转换精度**（每条记录保存）：库 `datetime` 只有微秒分辨率且向下取整；
  FILETIME 原值原生分辨率 100 ns，被丢弃残差为 `(raw % 10) * 100` ns；
  NSDate 原值是 double，2026 年量级 ULP ≈ 119.2 ns，库再按精确有理数
  向下取整到微秒，残差逐值记录。引擎用独立整数/分数算术复算库入口结果，
  不一致直接抛错（`library_crosscheck: true`）。
- **来源精度区间**（仅当来源资料给出精度时）：
  - `plus_minus(δ)`：`[精确点 − δ, 精确点 + δ]`，用于时钟同步/误差声明；
  - `floor_cell(step)`：原值是向下取整槽位，真实时刻 ∈
    `[槽位精确点, 槽位精确点 + step)`，用于量化粒度声明。
- **判序决策表**：

| 情形 | 依据 | 结论 |
| --- | --- | --- |
| 同源（同 source / 同格式纪元单位），原值不同 | 原单位单调编码直接比较 | `raw_order_proven`，给出方向与原单位差值；界面同微秒也不影响 |
| 同源原值相等 | 原值无法再分 | `raw_equal_indistinguishable` |
| 跨源，双方有区间且相交 | 区间交叠 | `overlap_intersection_only`：只输出相交区间，不排序 |
| 跨源，双方有区间且不相交 | 区间位置 | `ordered_*_disjoint`：可定序并给间隔下界 |
| 跨源，任一方无精度 | 缺少误差边界 | `undecidable_precision_missing`：仅标称点序，标注待人工复核 |

## 来源资料未提供精度时能保留什么

1. 采用纪元、原值、原单位与库 `datetime` 的确定性换算——任何人可重算；
2. 转换精度/取整残差（格式层面的分辨率与丢零头）；
3. **同源记录的先后**：同一单调编码下原值大小即编码时刻顺序，
   不依赖来源是否声明精度（C1、C5 已演示）；
4. 跨源的**标称点序**，但必须标注“未经精度约束”，不得写成确定结论，
   也不能虚构相交区间；
5. 格式原生分辨率（100 ns / double ULP）只能说明编码位形下限，
   不能充当来源真实精度或时钟误差；
6. 补齐时钟同步、时区、量化方式或跨源同一事件锚点后，把精度规格
   登进 `evidence.json` 的 `sources[*].precision`，重跑
   `build` + `reopen --check` 即可升级结论，新旧清单 JSON 可比对。

## 边界与非目标

- 本原型是合并前的**判定与审计脚手架**，不实现两条时间线的实际合并/去重；
  C2 的相交区间正是合并器应消费的约束（区间内保持未定序）。
- 演示数据为合成字面值；精度区间规则是可复算的保守口径，真实案件中
  精度声明的解释（±误差还是量化粒度、是否含时区/ skew）应由检验人
  在 `source_notes.md` 与清单签认栏中确认。
- 未修改 `dissect/util` 库代码；`datetime` 界面路径保持原样。
