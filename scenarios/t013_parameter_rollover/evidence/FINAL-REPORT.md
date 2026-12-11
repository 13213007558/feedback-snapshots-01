# T013 ActiveJob 参数版本滚动切换 — 场景验收报告

- 实验: `fs17952cea32624aee`
- 时间(UTC): 2026-12-11T20:56:36.337Z
- 总结: **ALL CHECKS MET**

| 检查 | 结果 | 验收要点 |
| --- | --- | --- |
| `peers` | ✅ met | 四个客户端角色都完成并写出结果 |
| `artifact-files` | ✅ met | 台账中每个产物文件都存在，且字节摘要与该代原件的确定性产物一致 |
| `same-number-pairs` | ✅ met | 20 个同号请求在两库分别按旧版/新版参数产出与原件相符的摘要，且不跨代落文件 |
| `seeded-batches` | ✅ met | 目标库预置的一批新版（24）与新 worker 兼容读取的旧版迁移批（10）全部与原件相符 |
| `continuous-delivery` | ✅ met | 两套库 archive 队列的合法旧版/新版持续投递全部完成、零错误且各执行一次 |
| `deterministic-rejection` | ✅ met | 未知格式、结构损坏、解码器契约失败和错代格式都被确定拒绝：专属错误、终态、仅一次执行 |
| `same-number-cross-generation` | ✅ met | 同号 CROSS 请求交旧代 worker 时：旧版各出正确产物，新版被清晰拒绝而非反解成默认对象或串用旧产物 |
| `smooth-reload` | ✅ met | 重载为同时注册两代解码器的 worker 后，同号两代 CROSS2 作业全部零失败且产物相符 |
| `enqueue-p95` | ✅ met | 目标侧健康入队 P95（带版本标记的新版路径）不超过切换前标准入队 P95 的 1.25 倍 |

## 入队 P95

- 切换前标准路径 P95: 0.715 ms (n=400)
- 切换期版本参数路径 P95: 0.77 ms (n=400)
- 比值: 1.0769 (预算 ≤ 1.25)
