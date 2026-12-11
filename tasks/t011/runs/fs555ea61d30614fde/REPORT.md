# T011 GoodJob 切流事件终端证据报告

- Run ID: `fs555ea61d30614fde`
- 生成时间(UTC): 2026-12-11T21:02:57.995Z
- 总体结论: **全部验收项通过**（35/35）
- 数据库: 旧库 `LAB_OLD_HOST=10.4.2.2:5432`，新库 `LAB_NEW_HOST=10.4.2.3:5432`（本次 lab 请求内一次性 PostgreSQL 17 实例）

## 1. 三个业务件的最终结果

| 业务件 | 情形 | 旧库执行段 | 新库执行段 | 外部产物 | 客户端结论 |
| --- | --- | --- | --- | --- | --- |
| `BIZ-HANDOFF-LONG` | 退出等待超时 + 旧执行仍活 + 晚到旧结果 + 新库另一份已达客户端 | job 728143de… finished=yes execs=1 | job 03185897… finished=yes | `artifacts/results/BIZ-HANDOFF-LONG.new.new-primary.result.json` sha256:e2a1c1922f9e…✓<br>`artifacts/results/BIZ-HANDOFF-LONG.old.old-primary.result.json` sha256:8ee42c5b8cf7…✓ | 权威=new（首达 2026-12-11T21:01:34.813Z），共 2 份 |
| `BIZ-INFLIGHT-002` | 旧作业在观察窗口仍在执行，原地继续完成 | job 1291ea66… finished=yes execs=1 | 无该业务件行（未重复投递） | `artifacts/results/BIZ-INFLIGHT-002.old.old-primary.result.json` sha256:3120bb57cea7…✓ | 仅旧库一份，客户端按原侧收货 |
| `BIZ-ABORTED-003` | 进程真正中止、行锁遗留且未被认领，回收后接管完成 | job 54cdf053… finished=yes execs=2 | 无该业务件行（未重复投递） | `artifacts/results/BIZ-ABORTED-003.old.old-recovery.result.json` sha256:855e3d6ede70…✓ | 回收后由旧库新 worker 完成，客户端台账补记最终件 |

## 2. 验收检查明细

| 检查项 | 结果 | 证据摘要 |
| --- | --- | --- |
| artifact-manifest-integrity | ✅ PASS | artifacts=16 mismatches=0 [] |
| BIZ-HANDOFF-LONG:new:new-primary:product | ✅ PASS | result=succeeded product_verified=true runtime=1.001s |
| BIZ-HANDOFF-LONG:old:old-primary:product | ✅ PASS | result=succeeded product_verified=true runtime=18.0s |
| BIZ-HANDOFF-LONG:expected-result:old/old-primary | ✅ PASS | role=late-old-write |
| BIZ-HANDOFF-LONG:expected-result:new/new-primary | ✅ PASS | role=new-duplicate-client-copy |
| BIZ-HANDOFF-LONG:canonical-payload-identical-across-db-copies | ✅ PASS | payload_sha=["02ef5a632695028e04fd371e4f81cd944701154e40f2c21e33854e812ee255f3"] |
| BIZ-INFLIGHT-002:old:old-primary:product | ✅ PASS | result=succeeded product_verified=true runtime=13.001s |
| BIZ-INFLIGHT-002:expected-result:old/old-primary | ✅ PASS | role=allowed-to-finish-in-place |
| BIZ-INFLIGHT-002:canonical-payload-identical-across-db-copies | ✅ PASS | payload_sha=["bcd0700db921c3960d80330a6fbfe72dc6fc8208414429eeba1495639303ae99"] |
| BIZ-ABORTED-003:old:old-recovery:product | ✅ PASS | result=succeeded product_verified=true runtime=12.011s |
| BIZ-ABORTED-003:expected-result:old/old-recovery | ✅ PASS | role=reclaimed-and-completed |
| BIZ-ABORTED-003:canonical-payload-identical-across-db-copies | ✅ PASS | payload_sha=["88d92a99292040f0e33d40029701925930da01fb7bee5431880af9a86658d8c3"] |
| handoff:duty-receipt-issued-after-exit-wait-timeout | ✅ PASS | wait_s=6.0 receipt=duty-handoff-fs555ea61d30614fde |
| handoff:old-execution-still-running-after-receipt-window | ✅ PASS | old checkpoint-1 jobs=1 unfinished=1 |
| handoff:sigterm-landed-during-long-execution-and-old-process-finished-it | ✅ PASS | start=17996.221 term=18000.95 finish=18014.221 |
| handoff:client-received-new-copy-first-and-ledger-keeps-both | ✅ PASS | authoritative=new deliveries=["new/new-primary", "old/old-primary"] |
| handoff:new-result-timestamp-precedes-late-old-write | ✅ PASS | new_finished=2026-12-11T21:01:34.800Z old_finished=2026-12-11T21:01:44.805Z |
| inflight:old-side-completed-in-place | ✅ PASS | old_final_jobs=1 finished=true |
| inflight:not-re-delivered-to-new-database | ✅ PASS | new_db_segments_present=false new_result_files=false |
| inflight:observed-active-in-checkpoint-window | ✅ PASS | checkpoint-1 unfinished=1 |
| aborted:old-abort-worker-produced-claim-but-no-result | ✅ PASS | claims=1 abort_results=0 |
| aborted:orchestrator-sigkilled-dedicated-worker | ✅ PASS | pid=22 lock_id=24b33bf2-d45e-40d7-966b-e85bb59ddafe |
| aborted:stale-process-lock-reclaimed-via-goodjob-release | ✅ PASS | dead_lock=24b33bf2-d45e-40d7-966b-e85bb59ddafe before=1 |
| aborted:orphaned-row-still-locked-at-window-and-unclaimed-by-new-side | ✅ PASS | window jobs=[{:finished=>nil, :locked_by=>"24b33bf2-d45e-40d7-966b-e85bb59ddafe"}] |
| aborted:recovery-worker-completed-business-once | ✅ PASS | final_finished_unlocked=true ghost_executions=false successful_executions=1 |
| aborted:aborted-attempt-preserved-open-then-interrupted-and-taken-over | ✅ PASS | open_ghost_at_checkpoint=true final_interrupted_marker=true recovery_segment_12s=true final_unfinished=false |
| aborted:new-database-never-claimed-the-old-row | ✅ PASS | new DB has no BIZ-ABORTED rows |
| load:goodjob-enqueue-writes-zero-failures | ✅ PASS | enqueued=1350 failures=0 |
| load:raw-health-writes-zero-failures | ✅ PASS | raw_writes=1350 failures=0 |
| load:new-side-normal-enqueue-p99-under-180ms | ✅ PASS | p99=2.166 p95=1.813 max=14.423 samples=1350 |
| load:raw-write-p99-under-180ms | ✅ PASS | p99=0.262 samples=1350 |
| load:all-enqueued-pings-executed-on-new-side | ✅ PASS | enqueued=1350 ping_execution_lines=1350 new_job_rows=1350 unfinished=0 |
| topology:old-db-has-goodjob-segments | ✅ PASS | old jobs=3 |
| topology:new-db-has-goodjob-segments | ✅ PASS | new jobs=1351 |
| topology:evidence-covers-both-provisioned-databases | ✅ PASS | segment phases captured for old/new |

## 3. 退出等待超时与交棒回执（BIZ-HANDOFF-LONG）

值班回执 `coord/duty-receipt.json`：
```json
{
  "receipt_id": "duty-handoff-fs555ea61d30614fde",
  "issued_at": "2026-12-11T21:01:37.538Z",
  "window": "pre-cutover-old-pg -> new-pg",
  "signal": "SIGTERM",
  "exit_wait_seconds": 6.0,
  "handoff_receipt_issued": true,
  "handoff_statement": "值班回执：旧后台退出等待超时，交棒流程显示已完成",
  "old_primary_pid": 21,
  "old_primary_alive_at_receipt": true,
  "observed_truth": {
    "note": "退出等待到时不等于作业退出；GoodJob shutdown_timeout=-1 仍在等待长期执行完成",
    "running_business_rows": [
      {
        "id": "728143de-e413-40a8-bcf8-5fd4df65f102",
        "active_job_id": "728143de-e413-40a8-bcf8-5fd4df65f102",
        "job_class": "T011::Jobs::BusinessJob",
        "locked_by_id": "8dc4fd99-d29b-429f-bff8-2a0f3bed3d7f",
        "locked_at": "2026-12-11 21:01:26.776615",
        "created_at": "2026-12-11 21:01:26.482935"
      },
      {
        "id": "1291ea66-530a-4078-95e4-0a9d4222289c",
        "active_job_id": "1291ea66-530a-4078-95e4-0a9d4222289c",
        "job_class": "T011::Jobs::BusinessJob",
        "locked_by_id": "8dc4fd99-d29b-429f-bff8-2a0f3bed3d7f",
        "locked_at": "2026-12-11 21:01:26.782932",
        "created_at": "2026-12-11 21:01:26.49679"
      },
      {
        "id": "54cdf053-b09e-4153-a9de-77ec11f5e7a8",
        "active_job_id": "54cdf053-b09e-4153-a9de-77ec11f5e7a8",
        "job_class": "T011::Jobs::BusinessJob",
        "locked_by_id": "24b33bf2-d45e-40d7-966b-e85bb59ddafe",
        "locked_at": "2026-12-11 21:01:26.767773",
        "created_at": "2026-12-11 21:01:26.497769"
      }
    ]
  }
}
```

时间线（monotonic 秒，来自 `events.jsonl`）：

- `t=17995.141` worker:new-primary ready   1
- `t=17995.186` worker:old-abort ready   22
- `t=17995.196` worker:old-primary ready   21
- `t=17996.215` job:old-abort job-perform-start BIZ-ABORTED-003  22
- `t=17996.221` job:old-primary job-perform-start BIZ-INFLIGHT-002  21
- `t=17996.221` job:old-primary job-perform-start BIZ-HANDOFF-LONG  21
- `t=18000.95` worker:old-primary sigterm   
- `t=18001.949` orchestrator abort-sigkill BIZ-ABORTED-003  22
- `t=18003.185` job:new-primary job-perform-start BIZ-HANDOFF-LONG  1
- `t=18004.187` job:new-primary job-perform-finish BIZ-HANDOFF-LONG new-primary 1
- `t=18009.222` job:old-primary job-perform-finish BIZ-INFLIGHT-002 old-primary 21
- `t=18014.221` job:old-primary job-perform-finish BIZ-HANDOFF-LONG old-primary 21
- `t=18015.755` worker:old-recovery ready   85
- `t=18015.812` job:old-recovery job-perform-start BIZ-ABORTED-003  85
- `t=18027.822` job:old-recovery job-perform-finish BIZ-ABORTED-003 old-recovery 85
- `t=18086.535` worker:old-recovery sigterm   

## 4. 真正中止作业的锁回收（BIZ-ABORTED-003）

`coord/recovery-reclaim.json`：
```json
{
  "dead_lock_id": "24b33bf2-d45e-40d7-966b-e85bb59ddafe",
  "at": "2026-12-11T21:01:45.735Z",
  "locked_jobs_before": [
    {
      "good_job_id": "54cdf053-b09e-4153-a9de-77ec11f5e7a8",
      "active_job_id": "54cdf053-b09e-4153-a9de-77ec11f5e7a8",
      "job_class": "T011::Jobs::BusinessJob",
      "finished_at": null,
      "locked_at": "2026-12-11 21:01:26 UTC",
      "serialized_params": {
        "job_id": "54cdf053-b09e-4153-a9de-77ec11f5e7a8",
        "locale": "en",
        "priority": null,
        "timezone": null,
        "arguments": [
          {
            "kind": "aborted",
            "duration": 12,
            "business_key": "BIZ-ABORTED-003",
            "_aj_ruby2_keywords": []
          }
        ],
        "job_class": "T011::Jobs::BusinessJob",
        "executions": 0,
        "queue_name": "t011-abort",
        "enqueued_at": "2026-12-11T21:01:26.497764214Z",
        "scheduled_at": null,
        "provider_job_id": null,
        "exception_executions": {}
      }
    }
  ],
  "jobs_released": 1,
  "concurrency_claims_released": null,
  "process_row_deleted": "#<GoodJob::Process:0x0000ffff8168fed0>",
  "rows_after": []
}
```

## 5. 新端持续写入健康与延迟（独立负载容器）

```json
{
  "run_id": "fs555ea61d30614fde",
  "role": "independent-load-container",
  "side": "new",
  "started_at": "2026-12-11T21:01:25.315Z",
  "ended_at": "2026-12-11T21:02:55.899Z",
  "duration_s": 90.0,
  "target_rate_per_s": 15.0,
  "enqueued": 1350,
  "enqueue_failures": 0,
  "enqueue_latency_ms": {
    "count": 1350,
    "min_ms": 0.679,
    "p50_ms": 1.354,
    "p95_ms": 1.813,
    "p99_ms": 2.166,
    "max_ms": 14.423,
    "mean_ms": 1.334
  },
  "raw_writes": 1350,
  "raw_failures": 0,
  "raw_write_latency_ms": {
    "count": 1350,
    "min_ms": 0.06,
    "p50_ms": 0.114,
    "p95_ms": 0.19,
    "p99_ms": 0.262,
    "max_ms": 0.667,
    "mean_ms": 0.121
  },
  "sample_failures": []
}
```

- 验收阈值：GoodJob 入队普通写 P99 < 180 ms；实测 **2.166 ms**。
- 健康写失败：GoodJob 入队 0/1350；裸写 0/1350。

## 6. 外部产物清单（sha256）

| 产物路径 | 字节 | sha256 |
| --- | --- | --- |
| `artifacts/claims/BIZ-ABORTED-003--old--old-abort--22.claim.json` | 279 | `ea5ca3e2129dc1b2ffb339f322c438f8d7f8f86b1d298b441bd08b6a38715166` |
| `artifacts/claims/BIZ-ABORTED-003--old--old-recovery--85.claim.json` | 282 | `395fee892d138900feb6ba089d1daa6ffb772e2a81fd948319a6aff55e14a1bb` |
| `artifacts/claims/BIZ-HANDOFF-LONG--new--new-primary--1.claim.json` | 285 | `23331e1f813aa6b3cd8540f5628726283d0aa38c4a6e1f56361274e634957770` |
| `artifacts/claims/BIZ-HANDOFF-LONG--old--old-primary--21.claim.json` | 287 | `4ab0ce54dda30d996539adbf826e51471a2fe80339925c6ad98708af76bd62cb` |
| `artifacts/claims/BIZ-INFLIGHT-002--old--old-primary--21.claim.json` | 283 | `156444e0aa16c2a3a2f5a6c7c1ce79082bf23d126075af60b29bb283795a2d0a` |
| `artifacts/heartbeats/BIZ-ABORTED-003.jsonl` | 2470 | `a24f366f5fe57d5ff0965c1f475c0b00d55b15aab66427c820804f157e832796` |
| `artifacts/heartbeats/BIZ-HANDOFF-LONG.jsonl` | 2636 | `d7201a4fef26cdea90a4c5799e6d2087d00b2fbd8eeab43fb962deaa488aad9b` |
| `artifacts/heartbeats/BIZ-INFLIGHT-002.jsonl` | 1800 | `da9c59cf64bcf2520faed5212e74285240d9bd129eb8a99930ee675ef9849721` |
| `artifacts/products/BIZ-ABORTED-003.old.old-recovery.product.json` | 638 | `855e3d6ede709503398a9911bbb7c299a3ae8f5c3939b12930355ec0e79d7d01` |
| `artifacts/products/BIZ-HANDOFF-LONG.new.new-primary.product.json` | 643 | `e2a1c1922f9e51b36421ba70c97b929bcfa048eb1a84444f9c3672257c5d2506` |
| `artifacts/products/BIZ-HANDOFF-LONG.old.old-primary.product.json` | 643 | `8ee42c5b8cf7ab3456038f78acf9473f1b50bce67f4d2720d2aecf1b1b7b01c9` |
| `artifacts/products/BIZ-INFLIGHT-002.old.old-primary.product.json` | 641 | `3120bb57cea70efae4b01b54847d2ce3e30005fcbd6681fc82c6fa2a01bad58c` |
| `artifacts/results/BIZ-ABORTED-003.old.old-recovery.result.json` | 672 | `8243908e5b4979744bc9f247f03d148f922357243b7e6ab265f82fd61a442835` |
| `artifacts/results/BIZ-HANDOFF-LONG.new.new-primary.result.json` | 675 | `ffd3d0acb628595d68c156a8d77417bb54ea1f51d6164dbdb93b7c740a542d52` |
| `artifacts/results/BIZ-HANDOFF-LONG.old.old-primary.result.json` | 676 | `675b236546efa6436830917a98f6b7f7c2ec8b74aeb8543c49e365fd3164bd91` |
| `artifacts/results/BIZ-INFLIGHT-002.old.old-primary.result.json` | 674 | `dda4edc03c829beed13ceef36dccf72cbdf570081c943c2c94fd9576495ca2de` |

## 7. 复现方式

在仓库根目录（本工作区）通过实验室入口提交一次双 peer 请求（旧/新 PostgreSQL 由 lab worker 自动 provision）：

```bash
python3 .lab/lab.py --peers 2 --seconds 220 -- bash -lc 'cd /work && ruby tasks/t011/bin/peer.rb'
```

单 peer 自包含模式（负载作为容器内子进程）：

```bash
python3 .lab/lab.py --seconds 220 -- bash -lc 'cd /work && ruby tasks/t011/bin/peer.rb orchestrate'
```

运行结束后查看本目录 `verdict.json`，或重新生成报告：

```bash
T011_RUN_ID=<run-tag> ruby tasks/t011/bin/peer.rb report
```

所有数据库执行段快照位于 `segments/<side>-<phase>.json`，原始事件位于 `events.jsonl`。
