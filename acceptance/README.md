# Async::Pool 停机过程本地验收

对应任务 `FB-20261208-WORK-57427`：机房关闭服务前让 `Async::Pool` 停止接新任务，
并核对停机过程中不同阶段的资源处置。

## 运行

无需安装测试框架，使用仓库锁定的 Ruby 3.3 + async 环境：

```sh
sh acceptance/run.sh
# 等价于：
sh .feedback/ruby-env.sh ruby -Ilib acceptance/shutdown_acceptance.rb
```

退出码 `0` 表示全部检查通过；脚本会打印每条 `PASS/FAIL`、一条 `AUDIT` 审计记录
（每个底层 `close` 的对象与次序、各原任务的实际结果、停机中/停机后新借用的响应）。

仓库原生 sus 回归位于 `test/async/pool/shutdown.rb`，随完整套件运行：

```sh
bundle exec sus
```

## 验收场景与判据

`shutdown_acceptance.rb` 的 A 段在**同一个池**内编排完整停机演练（`limit: 3`，
三个只记录动作的 `RecordingResource`）：

- `idle`：编排期保留的空闲租约，停机 `drain` 首先关闭它——核对「已经关闭的空闲资源」。
- `ok`：普通在途任务持有，收到放行事件后正常归还——核对「成功归还的对象」，
  原任务结果记录为 `:returned`，随后底层 `close` 恰好一次。
- `bad`：在途任务的业务调用抛出 `ShutdownAcceptance::BusinessError`，错误处理把
  资源标记为不可复用并释放——核对「错误后应退役的对象」，原任务实际结果记录为
  `[:business_error, ...]`，底层 `close` 恰好一次。
- `W`：归还前已挂在池等待队列上的借用任务；在任何归还发生前调用 `cancel`，
  核对其结局为 `Async::Cancel`，且三个仍被借用的资源使用数保持 `1`、`close` 日志为空
  ——等待者退出不会把仍在用的资源误算为已回收，也不会触发第 4 次构造。
- `S`：执行 `pool.close` 并记录完成时点；只有当空闲关闭、正常归还、故障退役全部
  落账后 `close` 才返回——这是「可以宣布完成」的时点，此时 `pool.closed?` 为真、
  `pool.resources` 为空。
- 停机开始后立即尝试新借用，以及 `close` 完成后的新借用（普通与块形式），
  响应均为 `Async::Pool::ClosedError`，且构造计数与 `close` 计数不再增加
  ——池在停机时停止接单、不再分配。
- 完成后再次调用 `pool.close`（含一个并发重复触发），`close` 审计日志仍只有
  `[["idle", 1], ["ok", 1], ["bad", 1]]`——重复触发停机不重复关闭对象。

B 段覆盖未经捕获的业务错误经 `acquire` 块传播（`task.wait` 侧记录到
`BusinessError`）、资源经 `ensure` 归还后由停机关闭一次，以及停机后借用被拒。

`sus` 规格 `test/async/pool/shutdown.rb` 以相同契约给出 4 个可重复的回归用例，
并额外覆盖「停机接管已排队等待者时以 `ClosedError` 失败」的路径。

## 实现契约

`lib/async/pool/controller.rb` 引入单向幂等的停机状态机 `:open → :closing → :closed`：

- `Controller#accepting?` / `#closing?` / `#closed?` 暴露状态；
- `Controller#close` 首次调用即进入 `:closing`（新借用立即抛
  `Async::Pool::ClosedError`），`drain` 等待并收尾所有资源，结束后置 `:closed`
  并广播；重复或重入调用直接返回，资源仍由 `retire` 的身份删除保证每个 `close` 一次；
- `Controller#acquire` 与 `#wait_for_resource` 在非 `:open` 状态下拒绝借用。
