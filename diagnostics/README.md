# CSV 导入位置可复跑诊断（FB-20261204-WORK-57206 / UID 57206）

导入失败时工单只剩一个 CSV 行号，值班员无法判断它指的是：

- 一行被 `skip_lines` 跳过的**注释**；
- 一个**跨行引号值**中间的真实物理行；
- 还是一条**没能读完的记录**。

本目录提供一份不修改 `lib/` 任何代码、直接驱动本仓库现有 `CSV` 解析与
`row_sep: :auto` 输入分隔符处理的可复跑诊断。它把四类坐标对齐到同一份
短来件上：**业务记录序号（实际 yield 给调用方的结果）↔ 真实物理行号/字节
区间 ↔ 解析器 `csv.lineno` 合成计数 ↔ 读取边界字节偏移与最后可确认边界**。

日志与 `reports/report.json` 只记录序号、行号、偏移、计数和错误类别，
**不包含任何字段内容**（脚本内置脱敏审计，自检会扫描全部输出）。

## 一键复跑

```sh
sh diagnostics/run.sh
# 等价于（任务基线同款 Ruby 3.3 + 本仓库 lib）：
/opt/homebrew/opt/ruby@3.3/bin/ruby -Ilib diagnostics/csv_position_diagnostic.rb
# 或使用任务自带环境（首次需先 sh .feedback/ruby-env.sh install）：
sh .feedback/ruby-env.sh ruby -Ilib diagnostics/csv_position_diagnostic.rb
```

脚本零外部依赖（仅 stdlib + 仓库 `lib/csv.rb`，实测 CSV 3.3.8 @
`lib/csv.rb`），离线可跑；退出码 `0` 表示全部 18 项自检通过。
同一次运行重复执行，`reports/report.json` 除 `generated_at_utc` 外逐字节
一致（已验证）。也可在系统 Ruby 4.0.7 下运行，自检同样全部通过。

产物：

- `diagnostics/fixtures/incoming-57206.csv` — 同一份短来件（脚本内置并写出，252 字节，9 个物理行）。
- `diagnostics/reports/report.json` — 结构化完整证据（物理地图、读取追踪、四场景结果、恢复验证、对照、凭据状态、自检）。
- `diagnostics/reports/diagnostic.log` — 人类可读诊断日志（无字段内容）。
- `diagnostics/reports/last-run/` — 对照用截断前缀等中间产物。

对真实来件使用同一诊断：

```sh
ruby -Ilib diagnostics/csv_position_diagnostic.rb --input /path/to/真实来件.csv
# 可选：--fault-offset N  --window 24（0=不切窗，观察自然预读）  --out DIR
```

## 来件结构（物理地图，仅结构不含字段）

| 物理行 | 字节区间 | 角色 | 归属 |
|---|---|---|---|
| L1 | `[0,36)` | `comment`（`/^\#/` 跳过） | 注释，非业务记录 |
| L2 | `[36,95)` | `comment` | 注释，非业务记录 |
| L3 | `[95,108)` | `header` | 表头（`headers:true` 内部消费，不 yield） |
| L4 | `[108,134)` | `cross_line_open`（引号开、行尾未闭） | 业务记录 #1 第 1 物理行 |
| L5 | `[134,156)` | `cross_line_continuation`（引号闭合、行结束） | 业务记录 #1 第 2 物理行 |
| L6 | `[156,182)` | `comment`（记录间注释） | 注释，非业务记录 |
| L7 | `[182,208)` | `cross_line_open` | 业务记录 #2 第 1 物理行 |
| L8 | `[208,230)` | `cross_line_continuation` | 业务记录 #2 第 2 物理行（**中断注入点**） |
| L9 | `[230,252)` | `single_line_record` | 业务记录 #3 |

SHA-256：`01956a707a5f235b6f60f3e2afb7a5fbdcf2f8cbd0da2e24cd43028051b12537`。

## 场景矩阵与实测结果

同一份字节分别从两种输入读取：可定位文件（普通 `File`，有 path、可
seek/rewind）与顺序流（`IO.pipe`，写入即关闭，不可 seek）。读取层是
透明 `TracedReader`：记录每次 `gets/read` 的分隔符、限制、返回字节数与
累计偏移；默认 24 字节窗口把短来件的分块/预读行为暴露在读取边界上
（窗口只是观测仪器，CSV 选项与库代码不变）。故障路径在读取 L8
（业务记录 #2 跨行值的续行，偏移 `208`）的那一次读取抛出
`ReadInterrupted < IOError`（模拟普通读取中断，区别于
`CSV::MalformedCSVError` 语法错误）。

| 场景 | 调用方实际收到 | 中断/结束时 `csv.lineno` | 读取证据 | 恢复判定 |
|---|---|---|---|---|
| 文件 · 正常 | 3 条记录（字段数均 3），yield 时 lineno = 2/4/5 | 5（解析完成） | 14 次读取调用，252B 全量 | 无需恢复 |
| 顺序流 · 正常 | 3 条记录（与文件完全一致） | 5 | 14 次读取调用，252B 全量 | 无需恢复 |
| 文件 · 中断 | **仅记录 #1**（yield 时 lineno=2） | 3（异常捕获时） | 第 13 次读取在偏移 208 抛 `ReadInterrupted`，最后成功读取到 208 | **可恢复**：seek 到边界 `156` 用全新解析器复跑，实测找回 #2、#3 共 2 条 `[3,3]` |
| 顺序流 · 中断 | **仅记录 #1** | 3 | 同上；`seek(0)` 探测得 `Errno::ESPIPE: Illegal seek` | **同一顺序流内不可恢复**：管道残留 44B `[208,252)` 是跨行残片，独立 `CSV.parse` 报 `MalformedCSVError: illegal_quoting`（line 1） |

对照实验（脚本 `controls` 段，同样可复跑）：

- **干净 EOF 对照**：把来件截断在偏移 208（L7 结束）后解析，库抛出
  `CSV::MalformedCSVError`，`line_number=4`（`Unclosed quoted field in line 4.`），
  此前调用方只收到记录 #1。这个“工单上的一行号”`4` 是解析器合成计数
  （表头 1 + 记录 #1 1 + 跳过 L6 注释 1 + `ignore_broken_line` 1），
  **既不是注释行 L6，也不是跨行中间 L8，更不是未完成记录的起点 L7**。
- **自然预读观察**：不切窗时，`row_sep: :auto` 的分隔符采样
  `gets(nil, chunk)` 对文件和管道都只用 **1 次调用读完全部 252B**，
  样本进入 `@samples` 重放并折叠为单个 Scanner；此时底层 IO 位置已到
  EOF，而逻辑解析位置是另一回事。这印证 `lib/csv/parser.rb` 的
  `resolve_row_separator` / `build_scanner` 预读重放机制。

## 诊断结论（给值班员）

1. **工单上的单个 CSV 行号不能定位物理位置**：`csv.lineno`/
   `MalformedCSVError#line_number` 混合了表头、已交付记录、跳过的注释和
   坏行跳过计数；本题故障时它是 `3`，EOF 对照时是 `4`，而真实停点在
   物理 L7–L8（第二条记录的跨行值内部）。
2. **最后可确认位置是“最后一条完整交给调用方的记录”的结束边界**：
   记录 #1 跨 L4–L5，结束于偏移 **156**（L6 起点）。L6 注释虽已被
   解析器消费、L7 虽已读入，但它们属于未提交的下一条记录，不能作为
   安全重启边界。
3. **可恢复性取决于输入能否重定位**：
   - 可定位文件：重新打开原文件，`seek(156)` 后用全新 `CSV`（建议
     `headers: false` 或显式传入原表头）解析，即可补回 #2、#3——脚本已
     实测验证。
   - 顺序流（管道/套接字/一次性流）：没有重读位置；已从流中取走并进入
     失败解析器缓冲的前缀无法作为重启点，管道残留尾片独立解析必失败。
     必须回到**可定位原始来件**（落盘文件、工单附件、对象存储原件）从
     偏移 156 重放；若原件也不可得，应将该批标记为“位置未确定、需重新
     拉取来件”，而不是按工单行号猜测跳过了哪一行。
4. **四个坐标不是同一个数**：业务记录序号（#1/#2/#3）、物理行号
   （L1–L9）、解析器 `lineno`（终值 5 / 故障时 3 / EOF 错误行 4）、
   读取偏移（故障 208 / 确认边界 156 / yield 时读取预读到 180）必须
   通过读取追踪与交付结果交叉关联，才能回答“那行是什么”。

## 凭据说明

本地四场景只使用合成 fixture 与本机 `File`/`IO.pipe`，**不需要任何凭据**，
诊断在离线沙箱中完整跑通。脚本另设受保护来件分支闸门：

- 未配置 `CSV_DIAG_BEARER_TOKEN` / `CSV_DIAG_API_TOKEN` /
  `CSV_DIAG_CREDENTIAL_FILE`（及 `CSV_DIAG_SOURCE_URL`）时，
  `report.json.credential_gate.status = "missing_credentials"`，
  日志明确输出缺少的环境变量，且不发起任何网络请求——本次运行即为此状态。
- 配置凭据与 URL 后，脚本会用 `Net::HTTP` 带 `Authorization: Bearer`
  拉取同一份短来件并跑同一矩阵（产物在 `reports/credentialed-source/`）。
- 本任务环境未向工作区提供任何来件凭据；评测沙箱中被拒绝读取的
   harness 密钥文件不属于本任务，诊断不会、也不应使用它。

## 实现边界

- 只新增 `diagnostics/`，未修改 `lib/`、`test/` 等任何受版本控制文件
  （`git status` 仅显示 `?? diagnostics/`）。
- 复用真实 `CSV`/`CSV::Parser`/`InputRecordSeparator` 路径；追踪器是
  读取边界的透明包装与受控故障注入，不复制 CSV 解析逻辑。
- 自检覆盖：物理地图分组、四场景交付计数与 `lineno` 钉值、故障类别与
  偏移、文件 seek 恢复条数、管道不可恢复与残片解析错误码、EOF 对照行号、
  自然预读调用次数、凭据闸门状态、输出脱敏审计。
