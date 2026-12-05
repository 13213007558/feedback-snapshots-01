# 用途授权与健康探测分离 — 本地验收

对应任务 `FB-20261205-WORK-57272`（Async Pool 可选业务用途）。本目录用
**两个只记录动作的资源替身**（`RecordingResource`：R1/R2）和 **显式事件队列**
（`Async::Queue`）编排确定性时序，不依赖任何外部服务或端口。

## 运行

使用仓库 `.feedback` 锁定的 Ruby 3.3 + async 环境（无需安装 sus）：

```sh
sh acceptance/run.sh
# 或直接：
sh .feedback/ruby-env.sh ruby -Ilib acceptance/purpose_acceptance.rb
```

退出码 `0` 表示全部检查通过；`1` 表示存在失败或超时。最近一次运行结果见
[`ACCEPTANCE_OUTPUT.txt`](ACCEPTANCE_OUTPUT.txt)（98 条检查，0 失败）。

仓库自带的 sus 测试（含 `test/async/pool/purpose.rb` 的 8 个用例）在完整
开发依赖下可用 `bundle exec sus` 或 `bundle exec bake test` 运行。

## 实现的契约

- `Async::Pool::Controller#acquire(purpose = nil, **options, &block)` 新增可选
  用途，位置参数 `pool.acquire(:report)` 与关键字 `pool.acquire(purpose: :report)`
  等价；不传用途时行为与旧版本完全一致。
- 健康检查 `Resource#viable?` / `Controller#probe(resource)` 是**只读探测**：
  不增使用数、不改 `@available`、不触发用途授权、不调用业务方法。
- 用途核对 `Resource#allow_purpose?(purpose)` 在**交接边界**执行：此时池已经完成
  候选选择、健康检查与使用数认领（租约真实存在），但资源尚未交给请求块/返回值。
  决策每次借用实时求值，不缓存探测结果。
- 用途被拒抛出 `Async::Pool::PurposeDenied`（带 `resource` 与 `purpose`）；
  借用任务在核对期间被取消（`Async::Cancel`）同样进入回滚。`wait_for_resource`
  的 `rescue Exception` 只对本次认领的资源调用一次 `release`，按身份递减一份使用数，
  因此**不会撤销其他任务已经持有的租约**；multiplex 资源的其余占用与可借额度保持
  正确。
- 契约同时覆盖两条获取路径：池内可直接复用对象（`@available` 命中，走
  `viable?` + 认领）与等待期间新建资源（构造函数返回后登记 `@resources`，
  同样经过交接用途门）。
- 资源是鸭子类型：未实现 `allow_purpose?` 的旧式资源默认放行，保持向后兼容；
  内置 `Async::Pool::Resource#allow_purpose?` 默认返回 `true`，需要限制的资源
  覆写即可（返回 `false` 或抛出拒绝异常）。

## 场景与状态对账

| 段 | 显式事件控制的时序 | 核对的证据 |
| --- | --- | --- |
| A | 借用前直接探测 R1/R2；再用 `Controller#probe` 探测已登记 R1 | 探测只产生 `health` 记录；使用数/可借集合不变；无授权、无业务调用；未登记资源返回 `false` 且不建池资源 |
| B | H 先持有 R2 并停在 `holder_exit`；种子把 R1 归还为可复用；W1 带 `:admin`，健康完成后停在用途门 `auth_entered/gate`；W2 带 `:report` 落到池条件等待；随后 `w1.cancel`；W2 经 `business_entered` 获准；再放行 H、W2；最后一条普通借用 | W1 取消结局 `:cancelled` 且无业务/无通过记录；W2 拿到回滚后的 R1 并调用 `w2-report`；H 的 R2 租约计数始终为 1 且业务记录不变；H 正常退出后 R2 归零可借；下一条无用途借用落到 R2 并产生 `next-normal`；最终 `resources` 计数全 0、`available.to_a == [R1, R2]`、两替身未关闭 |
| C | C1 构造函数阻塞在 `created/create_release`；C2 新建资源用途被拒；C3 新建路径用途门取消 | 构造未返回时 `pool.size == 0`；获准新建路径业务真实调用；拒绝抛 `PurposeDenied` 且携带资源/用途；回滚后使用数 0、资源仍在可借集合且未关闭，后续普通借用成功；取消回滚同样精确 |
| D | 两个任务占满 concurrency=2 的 M；第三个任务在 `limit: 1` 下等待；释放持有者 0 | 两任务同一 M、使用数 2、可借集合清空；等待者释放前 `results.size == 2`；释放后等待者获准调用 `m-2`，计数稳定在 2 且从不超过 concurrency；全部退出后归零、回到可借集合 |
| E | 内置 `Resource`、位置/关键字用途、无钩子的 `LegacyDuckResource` | 无用途块/非阻塞借还不变；默认授权任意用途；两种传参等价；旧式鸭子资源带用途照常借出；池关闭回收 |
| F | keeper 持有 K；被拒借用在 limit=2 下新建 rejected-R 并被用途拒绝 | 拒绝抛 `PurposeDenied`；K 使用数仍为 1、业务仍只有 `keep-work`（他人租约未被撤销）；rejected-R 自身回滚为 0 且留在可借集合；keeper 退出后被拒资源承接下一条普通借用 |

脚本内每条断言都有独立编号输出（`PASS/FAIL`），失败项在汇总中列出并以非零
退出码结束；关键队列等待带超时，避免时序问题导致挂死。
