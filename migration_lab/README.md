# Solid Queue 双库迁移：事故复现与修复方案验证

`verify.rb` 在实验环境（两个独立 PostgreSQL 库 + 3 个负载容器）中用 Solid Queue
真实的表结构与领取语义（`ORDER BY priority, job_id ... FOR UPDATE SKIP LOCKED`，
唯一 `claimed_executions.job_id`）复现事故并验证修复方案。

```bash
python3 .lab/lab.py --peers 3 --seconds 150 -- bash -c 'cd /work && SCENARIO=broken ruby migration_lab/verify.rb'
python3 .lab/lab.py --peers 3 --seconds 150 -- bash -c 'cd /work && SCENARIO=fixed  ruby migration_lab/verify.rb'
```

容器角色：peer 0 = 生产者 + 覆盖监控 + 验收报告；peer 1 = worker 容器 1
（运行中途重载）；peer 2 = worker 容器 2。所有指标时间戳统一取新库时钟。

## 事故根因（SCENARIO=broken 复现）

账上无掉件但多出不可读结果，是三个独立缺陷叠加：

1. **双写无去重**：同一逻辑任务写入两个库同名队列，两侧各被执行一次
   （复现：1464 个逻辑任务产生 1464 份额外结果）。enqueue 台账只记投递，
   所以"没有掉件"，但结果层重复。
2. **同名队列 + 旧 worker 重载后指向新库**：队列名不含格式信息，旧代码
   worker 重载时切到新库 DSN，按熟悉的队列名领到新格式任务，按旧格式
   渲染产出不可读结果（复现：408 份）。
3. **两类共用线程池**：B 类慢报表（600ms）占满共享线程，A 类领取被堵
   （复现：A 类在 B 慢任务窗口内领取延迟 P99 = 3.8s，远超 100ms）。

## 修复设计（SCENARIO=fixed 验证）

1. **队列名按类拆分**（`reports_a` / `reports_b`），两库命名一致；worker
   只订阅本类队列，禁用 `*` 通配。领取过滤由 Solid Queue 的
   `WHERE queue_name = ?` 保证，旧 worker 物理上领不到异格式任务。
   兜底：worker 执行前校验 payload 格式，不匹配进 `failed_executions`
   报错，绝不产出垃圾结果（本次运行 0 次触发，证明队列隔离已足够）。
2. **双写 + 执行栅栏（fence）保证唯一性**：生产者为每个逻辑任务生成
   `dedup_key` 双写两库；worker 领取后先在指定协调库
   `migration_fences(dedup_key PRIMARY KEY)` 插入，冲突即丢弃本地副本
   （本次 1464 次丢弃 = 每个任务恰好执行一次）。结果表
   `report_results.dedup_key` 加唯一索引做最后防线。
3. **滚动重载 + 在途排空**：替换 worker 先上线再停旧线程；旧线程停止
   领取但把已接件做完（对应 Solid Queue 优雅停机语义）。监控按 50ms
   采样校验：任何 ready 非空的 (库, 队列) 必有心跳新鲜的订阅者。
4. **类间隔离**：每类独立队列 + 独立线程池，轮询间隔 ≤ 50ms
   （Solid Queue 默认 `polling_interval: 0.1` 在严格 100ms 约束下应调低）。

## 验收结果（fixed，全部 PASS）

- 丢失 0；重复 0；不可读 0；格式守卫 0 次触发
- 覆盖缺口 0（含重载窗口）；领取顺序违规 0；重复领取 0
- 重载时在途 2 件全部完成；旧库排空
- A 类领取 P99 = 75.6ms ≤ 100ms；B 慢任务窗口内 A 类等待 P99 = 75.6ms、
  max = 79.3ms ≤ 100ms（broken 对照：P99 = 3.8s）

## 迁移运行手册（对应到生产）

1. 新库建 Solid Queue 表 + `migration_fences` + 结果表 `dedup_key` 唯一索引。
2. 先部署新 worker（两类、各自队列、双库订阅、fence 开启），再切生产者
   双写——保证"能被处理的任务全程可接入"。
3. 生产者双写期间旧 worker 继续服务旧库；任何容器重载必须滚动进行
   （先起后停），旧进程完成已接件再退出。
4. 监控：覆盖心跳、`migration_fences` 冲突率、每类领取 P99；确认旧库
   ready/claimed 排空后，旧 worker 缩容至 0，生产者停写旧库。
5. 验收：结果可读性 100%、每类 P99 达标、健康队列类间等待 ≤ 100ms。
