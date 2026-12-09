# W03 小步合并中断恢复演练（LSM）

`lsm_merge_recovery_drill.py` 用可重复的端到端演练验证
FB-20261209-SS-W03 的四项验收：

1. 整理中断前已持有的旧读者快照在 SIGKILL、重开、恢复合并后仍读到自己那一版；
   崩溃前已确认的写入在重开后全部可见且内容哈希一致。
2. 约 32 MiB 库上，合并接近尾声（按 `pages_written()` 到完整合并页数的
   90%）时把维护子进程真实 SIGKILL；重开后完成合并的额外重写页数
   `< 一次完整合并页数 / 2`。
3. 恢复后的同步小写（300 次 autocommit `db[k]=v`）P99 ≤ 45 ms。
4. 恢复完成后连续三次重开并驱动 `work()`，不出现新的多段合并、合并页数为 0。

## 运行

```bash
# 使用仓库自带 .venv（editable 安装指向工作区根目录的 lsm.*.so）
.venv/bin/python -B drills/lsm_merge_recovery_drill.py \
    --workdir "$TMPDIR/lsm-w03"

# 快速冒烟（约 6 MiB 批次，秒级）
.venv/bin/python -B drills/lsm_merge_recovery_drill.py \
    --workdir "$TMPDIR/lsm-w03-quick" --quick

# 只跑某个配置 / 调整短操作粒度与中断点
.venv/bin/python -B drills/lsm_merge_recovery_drill.py --workdir DIR \
    --configs ac0,default --chunk-kb 64 --crash-frac 0.9
```

退出码 0 表示全部断言通过；完整指标与每项检查写入
`<workdir>/drill_report.json`。脚本只依赖标准库与 `lsm`，崩溃通过独立
子进程 `SIGKILL`（返回码 `-9`）实现，内容预言机由确定性键值公式独立计算，
不依赖被测库自身的扫描结果。

## 根因与修复

LSM 的合并本身支持跨多次 `lsm_work()` 短操作续跑：`Merge.aInput[]`
保存各输入段的恢复游标，`Level.lhs` 是正在追加的输出段，这些状态会被
`ckptExportLevel()` 序列化进 checkpoint。但每次短操作结束时
`lsmSaveWorker()` 只把工作快照写入共享内存快照槽（文件支撑的
`<db>-shm`）；数据库主文件的 meta-page checkpoint 仅在
`lsm_checkpoint()`（默认 `autocheckpoint=2048` KB 阈值、显式调用或干净
关闭）时更新。进程被 SIGKILL/`os._exit` 后，下一个打开者作为首个连接会
清零 shm 头并由 `lsmCheckpointRecover()` 从最后一个磁盘 meta checkpoint
恢复——该 checkpoint 早于合并建立（尤其在 `autocheckpoint=0` 的服务
配置下），于是近末段中断也会把整批合并从头重做，表现为几乎整批健康内容
被重写、后续写入被放大拖慢。

修复在 `src/lsm_sorted.c` 的工作驱动层（`doLsmWork()`/
`doLsmSingleWork()`/`sortedWork()`）：

- `sortedWork()` 上报本次调用是否有合并完成；`doLsmSingleWork()` 在发布
  工作快照前扫描是否仍存在 `Level.pMerge`（合并进行中）。
- `doLsmWork()` 在每个短操作块结束后，若合并仍在进行且自上次 checkpoint
  以来新增数据页达到 `LSM_MERGE_CKPT_PAGES`（64 页 ≈ 256 KiB），或合并
  在本块完成，则调用既有 `lsm_checkpoint()` 把含续跑游标的工作快照原子
  写入交替的两个 meta 页（带校验和与 fsync 顺序）。
- 这样崩溃后重开加载的 checkpoint 已包含近末段的合并进度与已写输出段，
  `mergeWorkerInit()` 沿 `Merge.aInput[]` 续跑，只重写最后一个持久边界
  之后的尾部；合并完成立即持久化，多次重开不会重做已完结整理。
- 不改变任何读可见性/MVCC 语义：中途 checkpoint 的仍是 worker 快照，
  旧读者靠 reader 槽与 freelist 条目携带的快照 id 保护其块不被回收。

## 实测（本机 arm64，chunk=64 KB，crash@90%）

修复后完整演练 20/20 通过：

| 配置 | 构建主文件 | 完整合并页数 F | 恢复重写 R | R/F | 写 P99 |
| --- | --- | --- | --- | --- | --- |
| `ac0`（autocheckpoint=0, autowork=0, automerge=64） | 29.0 MiB | 8619 | 891（3.48 MiB） | 0.103 | ≤ 0.4 ms（噪声轮 3.9 ms） |
| `default`（库默认选项） | 34.0 MiB | 10776 | 1107（4.32 MiB） | 0.103 | ≤ 0.24 ms |

对照组（未修复基线，quick 6 MiB、同样 crash@90%）：R=F=1500，
`R/F=1.000`。外部 `SIGKILL` 落在下一次短操作执行期间的补充实验同样得到
`R/F≈0.092`，内容哈希一致；Scenario B 中跨崩溃存活的旧读者最终哈希与
崩溃前完全相同，60 条并发已提交写入在新连接中与历史批合并哈希一致。
