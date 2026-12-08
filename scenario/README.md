# T19 — ObjectStore 跨域切流与分段完整性验收

对应任务 `SS-261208-T19`：备份服务的 JetStream ObjectStore 从旧域迁移到新域，
长下载跨过切流边界时必须保持开读时选中的对象版本，且失败分段不得被当作完整对象。

## 运行方式（反馈实验室，两个真实 NATS 域 + 并行容器）

在仓库根目录执行 `.feedback/lab.py`。lab worker 为每次实验启动 `old` / `new` 两个
`nats:2.11-alpine`（各自 `jetstream.domain=old|new`，leafnode 互联，服务容器内存
上限 192 MiB），并按 `--peers N` 启动 N 个工具容器，把本工作树挂载到 `/work`，
注入 `LAB_OLD_HOST/PORT/DOMAIN`、`LAB_NEW_HOST/PORT/DOMAIN`、`LAB_PEER`、
`LAB_PEERS`、`LAB_EXPERIMENT`，运行环境 `PYTHONPATH=/work/nats/src:/work`
（即直接使用本仓库修改后的 `nats` 源码）。

```sh
#  canonical 验收：2 个并行容器（每个容器在 old/new 每侧各 2 条读流）
.venv/bin/python .feedback/lab.py --peers 2 --seconds 240 -- \
    python scenario/t19_cutover.py

# 更高并发压力：4 个容器（共享 lab 同时承载整批任务时可能触发服务容器 OOM，
#  脚本的判据与取证不受影响；canonical 证据用 --peers 2）
.venv/bin/python .feedback/lab.py --peers 4 --seconds 240 -- \
    python scenario/t19_cutover.py

# 快速机械自检（缩短时间线，仍为双域 + 24 MiB 跨边界下载）
.venv/bin/python .feedback/lab.py --peers 2 --seconds 200 -- \
    python scenario/t19_cutover.py --quick

# 最小双域连通性/稳定性探针（1 个客户端容器，约 80s 周期探测）
.venv/bin/python .feedback/lab.py --peers 1 --seconds 150 -- \
    python scenario/t19_cutover.py --probe-live

# 离线内容/分块/RSS 逻辑自检（不需要 broker）
.venv/bin/python scenario/t19_cutover.py --selftest
```

每个 peer 输出 `T19_PEER_RESULT <json>`；peer 0（导演）额外输出
`T19_BIG_RESULT <json>`（24 MiB 独立下载子进程）和最终 `T19_VERDICT <json>`。
协调与证据文件在 `.lab/t19/<LAB_EXPERIMENT>/`：`go.json`、`ready-*`、
`boundary1.json`（旧->新）、`boundary2.json`（切回旧）、`peer-*.json`、
`peer-*.log`、`verdict.json`、`big-result.json`、`big-child.log`、
`big-24m.verified`（成功后原子提升）、`audit-pre.json`、`audit-post.json`、
`faults.json`、`leaf-plane.json`。

## 验收判据（`T19_VERDICT.pass` 必须全 true）

- 全部 peer 产出结果；两个真实域可达，leaf 数据面双向可传 ObjectStore 帧。
- 每个 peer 在 `old`、`new` 每侧各有至少 2 条常驻读流（`rd-<peer>-<side>-0/1`）。
- 全舰队逻辑上传在有限重试后零失败；全舰队没有任何
  `DigestMismatchError` / `ObjectIncompleteError` 完整性事件。
- 24 MiB 对象（canonical 运行使用 128 KiB 段，共 192 段）由独立子进程流式
  下载，段回调逐段比对确定性源模式，最终 SHA-256 与开读时固定的 `ObjectInfo`
  一致；`started_at < boundary1.at < finished_at` 证明下载跨过旧->新边界。
- 内存判据双口径记录：子进程 `/proc/self/status` VmRSS 采样峰值相对连接/建桶、
  预热后的基线的增量（`extra_peak_rss_kb`，周期性 `malloc_trim`），以及
  `tracemalloc` 跟踪的下载路径 Python 分配峰值（`py_stream_peak_kb`）。库的流式
  路径在本地 24 MiB/192 段确定性测试中 traced peak ≈ 0.1 MiB（
  `nats/tests/test_object_store_integrity.py::test_streaming_24m_keeps_python_heap_bounded`，
  断言 < 4 MiB）；判据要求流式 Python 峰值 ≤ 12 MiB，进程 VmRSS 增量同时如实输出。
  路径上只缓冲单个分段，不拼接整个对象。
- 边界前用 `get_info()` 选中 V1 并以 `info=` 固定句柄发起的慢速下载跨过边界后
  仍返回 V1 摘要（`audit-pre.json`）；边界后向 NEW 发布 V2，新读取按当时承诺的
  V2 返回（`audit-post.json`）。
- 切回 OLD 后植入两类坏分段对象（仅 3/5 段的截断流、段长正确但一字节被改的
  损坏流），在 OLD 与 NEW（经 leaf 传播）两侧都必须抛出
  `ObjectIncompleteError` / `DigestMismatchError`，且 `.part` 永不提升为
  `.verified`（`faults.json` 4/4 rejected）。

## 库修复

`nats/src/nats/js/object_store.py` 的 `ObjectStore.get`：

- 新增关键字参数 `info: ObjectInfo | None`（固定选中版本）与 `chunk_cb`
  （逐段回调，支持协程）。传入 `info` 时不再重新读取最新 meta，整个下载绑定该
  版本的 `nuid` / `size` / `chunks` / `digest` / 分段大小；长下载在切流/重载
  前后都读自己选中的版本。
- 下载结束（无论迭代器因何结束）后统一做分段计数、总字节、逐段边界与 SHA-256
  校验；缺失/多余/截断/越界分段抛 `ObjectIncompleteError`（`DigestMismatchError`
  子类，见 `nats/src/nats/js/errors.py`），摘要不符抛 `DigestMismatchError`；
  部分内容绝不作为完整对象返回。
- 订阅在 `finally` 中始终释放；`writeinto` 流式路径只保留单段缓冲，内存与对象
  大小无关。

无 broker 的状态机测试见 `nats/tests/test_object_store_integrity.py`（10 例，
覆盖固定句柄、流式 sink、截断、同长异版本拼接、损坏段、多余段、边界违例、
缺少 pending 提示、回调失败释放订阅、空对象）。
