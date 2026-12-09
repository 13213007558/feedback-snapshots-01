# FB-20261209-SS-R05 — 异常链诊断的有界化与时延恢复

场景：值班页展示 Loguru 生成的异常链；批处理产生大型关联异常后，进程 CPU 长时间走高，
落盘量却不大；关闭 `diagnose` 能降延迟，但会丢失“哪些业务真的失败、失败在哪一层”的归属。

## 根因

`loguru/_better_exceptions.py` 的 `ExceptionFormatter` 对链上**每个**节点调用
`traceback.format_exception_only(type, value)`。该标准库函数会构造完整
`TracebackException` 树，递归遍历该节点的整条 `__cause__`/`__context__` 后缀与
`ExceptionGroup` 子节点并提取帧、读源码。Loguru 自身已经在遍历同一条链，于是单次
日志的格式化开销对链长呈 O(N²)，且深链（约 >1000 层）会触发 `RecursionError`。
格式化发生在 `Handler.emit` 的业务调用线程内、入队之前（`enqueue=True` 也一样），
所以 CPU 饱和会直接抬高正常请求时延；输出经过 `max_length` 截断，落盘量看起来不大。

## 改动

- `loguru/_better_exceptions.py`
  - 单节点异常头改用根级 `TracebackException(..., _seen=set())`（输出与
    `traceback.format_exception_only` 一致），消除每节点重建后缀树的 O(N²)；
    当 `traceback.format_exception_only` 被 monkeypatch 时仍走原调用缝
    （上游 `test_invalid_format_exception_only_*` 保持通过）。
  - 新增 `max_exceptions`（默认 64）预算：普通链（≤ 预算）走原递归渲染，输出逐字节不变；
    超长线性链改走迭代的有界报告——最深根因节点与最外层业务边界节点保留完整 traceback，
    中间关联以每行一条的紧凑身份（`类型: 截断消息`，保留业务号/层标记）列出，
    并有稳定的 `Loguru exception-chain boundary` 边界标记与计数；紧凑行有硬上限。
  - 递归链遍历加入深度保护，剩余链改走迭代紧凑摘要，任意深度不再 `RecursionError`。
  - 宽 `ExceptionGroup` 仍由上游 15 子节点 / 10 层深度上限约束，并受益于 O(1) 头格式化。
- `loguru/_logger.py` / `loguru/_defaults.py` / `loguru/__init__.pyi`：
  `logger.add(..., max_exceptions=)` 与 `LOGURU_MAX_EXCEPTIONS` 环境变量、类型存根、文档串。
- `tests/test_exception_chain_budget.py`：16 个新测试（普通链完整、长链边界/计数/归属、
  极深链无递归、紧凑上限、业务号回查、参数校验、`add`/`configure` 接线、notes/SyntaxError、宽组）。
- `README.md`：新增 “Bounding very long exception chains” 说明。
- `.feedback/incident/`：同段比较验收脚本与证据（本目录）。

## 同段比较验收

`duty_incident.py` 在一个进程内产出三段证据（仅依赖标准库与 Loguru 公开 API，默认配置）：

1. 栈采样：后台线程每 2ms 用 `sys._current_frames()` 采样并聚合
   `_better_exceptions` / handler / 业务帧，附带代表性 Python 栈；
2. 真实落盘结构：写入临时文件的 Loguru file sink，回读并解析记录，校验
   `BIZ-LOOKUP-007` 普通链按 `database→repository→service→controller` 完整有序，
   风暴业务号 `BIZ-STORM-00000` 的长链记录含边界标记、字节上限与同业务号归属计数；
3. 业务延迟：8 线程混合 240 个正常请求与 480 个异常请求（异常流量 = 正常 2 倍），
   逐请求计时，断言正常请求零失败且 P99 < 50ms。

```sh
# 本机（macOS + .venv，编辑态安装本仓库）
.venv/bin/python .feedback/incident/duty_incident.py --tag fixed

# Linux 实验室（评测同镜像 feedback-sysstore:20261210，挂载 /work）
python3 .feedback/lab.py --seconds 180 -- python3 /work/.feedback/incident/duty_incident.py --tag lab-fixed

# 基线对照：先导出 pinned upstream 28349be（已放在 .feedback/incident/.baseline，gitignore）
python3 .feedback/lab.py --seconds 240 -- bash /work/.feedback/incident/lab_baseline.sh
# perf/strace 外部栈证据
python3 .feedback/lab.py --seconds 240 -- bash /work/.feedback/incident/lab_profile.sh
```

## 实测结果（证据见 `evidence/`）

| 运行 | 规模 | 墙钟 | 错误请求 P50/P99 | 正常请求 P99 | 结论 |
|---|---|---|---|---|---|
| 基线 upstream 28349be（Linux 容器，`lab-baseline.json`） | 120 正常 + 240 错误，D=160，8 线程 | 60.98s（CPU 76s） | 2018 / 2466 ms | 13.87 ms（样本小、竞争较轻） | 栈样本 45669 在 `_format_exception`、28466 在 `tokenize`；无边界 |
| 修复版（Linux 容器，`lab-fixed-full.json`，最终代码） | 240 正常 + **480 错误（2×）**，D=160，8 线程 | 2.43s（CPU 2.6s） | 39.6 / 55.2 ms | **1.91 ms** | 全部 gates 通过，零失败，边界与业务号归属完整 |
| 修复版（macOS 本机，`fixed-full-local.json`） | 同上 | 1.62s | 19.4 / 42.3 ms | 24.58 ms | 全部 gates 通过（本机宿主机负载更高） |
| 相同 quick 规模本地对照（`fixed-quick.json` / `baseline-quick.json`） | 40 + 80，D=80，4 线程 | 0.26s vs 4.80s | 11 / 26 ms vs 238 / 272 ms | 10.7 vs 0.58 ms（n=40，噪声大） | 单链格式化 D=500 直测：1455 ms → 3.2 ms |

`lab-profile.txt` 中 `strace -c -f` 显示修复后 quick 负载的 `write` 仅 124 次、
占 0.08% 时间，`openat` 主要是 linecache/导入探测；CPU 集中在 Python 格式化微路径与
futex/GIL 调度，证明瓶颈在格式生成阶段而非 sink 落盘。

## 测试

```sh
.venv/bin/python -m pytest tests/test_exception_chain_budget.py tests/test_exceptions_formatting.py -q
# 全量（本机需 freezegun/colorama，可从 uv 缓存拼 PYTHONPATH；评测环境按 .feedback/requirements.txt 准备）
.venv/bin/python -m pytest tests/ -q
```

当前工作区全量结果：`1655 passed, 53 skipped`（含新增 16 个测试；跳过项为版本/平台/可选依赖，
其中 `test_type_hinting.py` 的 mypy 用例因环境未装 mypy 跳过）。新增测试在 Linux 实验室镜像
（Python 3.13.5 + pytest 9.2.0）中以 `--noconftest` 单独运行亦为 `16 passed`。
