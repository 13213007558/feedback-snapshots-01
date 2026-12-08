# Plyvel 快照租约审计场景 — 验收报告

- 任务: `SS-261208-W11` (WAL/LSM 并发与崩溃恢复)
- 规模: `full`
- 生成时间: 2026-12-08T19:45:39+0000
- Python: 3.12.11 ; Plyvel: 1.5.1 ; LevelDB: 1.23
- 平台: macOS-26.5.2-arm64-arm-64bit (arm64)

## 判据结果

### `C0_candidate_set` — ✅ PASS G0 compaction materializes candidate SST set

audit range settled into 22 table files

- `candidate_count` = `22`

### `C1_consistency` — ✅ PASS Leased audit cursor reads the frozen G0 snapshot end to end

rows=1600/1600 anomalies=0 writer_errors=0 scan_seconds=5.24

- `scan_rows` = `1600`
- `expected_rows` = `1600`
- `anomaly_count` = `0`

### `C4_candidate_retention` — ✅ PASS Compaction-obsolete candidates retained while cursor alive

retained 22/22 candidate files; open candidate handles=22; sampler max retained=22

- `retained_count` = `22`
- `candidate_count` = `22`
- `open_candidate_handles` = `22`
- `sampler_max_retained` = `22`
- `compaction_started` = `True`
- `compaction_done` = `True`

### `C2_close_semantics` — ✅ PASS Close and repeated close have clear, idempotent behavior

{"cursor_closed_flag": true, "cursor_first_close": true, "cursor_second_close": false, "cursor_use_after_close_raises": true, "lease_close_returns_true_first": true, "lease_closes_child_cursor": true, "lease_first_close": true, "lease_second_close": false, "lease_use_after_close_raises": true}

- `cursor_use_after_close_raises` = `True`
- `lease_closes_child_cursor` = `True`
- `lease_use_after_close_raises` = `True`
- `registry_drained` = `True`

### `C5_reclaim_deadline` — ✅ PASS Reclaimable candidate files released within 2s of cursor drain

close->gone=0.070s (sweep=0.070s wait=0.000s); remaining=0; open candidate handles after=0

- `close_to_gone_seconds` = `0.0699`
- `sweep_seconds` = `0.0698`
- `release_wait_seconds` = `0.0001`
- `deadline_seconds` = `2.0`

### `C3_cross_process_durability` — ✅ PASS All confirmed dual-writer writes read in a new process

readback rc=0 result={"db": "/tmp/claude-501/plyvel-audit-acceptance/candidate/db", "mismatched": 0, "missing": 0, "receipts": 300, "role": "readback", "scan_entries": 1547, "sweeps": [{"prefix": "audit:", "seconds": 0.0097}, {"prefix": "conf:", "seconds": 0.01}]}

- `returncode` = `0`
- `receipt_count` = `300`

### `C7_hotkey_p99_overhead` — ✅ PASS Hot-key read P99 overhead of snapshot-lease path <= 25%

median lease/raw P99 ratio=1.0796 (budget 1.25); worst round=1.0806; queue-wrapper median ratio=1.0393

- `median_p99_ratio` = `1.0796`
- `worst_round_p99_ratio` = `1.0806`
- `queue_wrapper_median_ratio` = `1.0393`
- `budget_ratio` = `1.25`

| 轮次 | raw P99 (us) | lease P99 (us) | 比值 |
| --- | --- | --- | --- |
| 1 | 1.042 | 1.125 | 1.0796 |
| 2 | 1.041 | 1.125 | 1.0806 |
| 3 | 1.042 | 1.125 | 1.0796 |

### `C8_naive_counterexample` — ✅ PASS Naive early snapshot release reproduces cross-generation reads

first page stayed on v0 (25 rows); later live-DB page observed 120/120 new-generation rows

- `first_page_rows` = `25`
- `drifted_rows` = `120`
- `total_rows` = `120`

### `C6_crash_control` — ✅ PASS SIGKILL during compaction: candidates retained, reopen view and file occupation verified

best attempt=1 sigkill=True mid_compaction=True; readback rc=0 receipts=600 missing=0 mismatched=0 scan_entries=10600; holders after reopen={}

- `seeded` = `True`
- `compacting_marker` = `True`
- `pre_compaction_sst` = `36`
- `returncode` = `-9`
- `sigkill` = `True`
- `done_marker_present` = `False`
- `mid_compaction_signature` = `True`
- `receipts` = `600`

崩溃瞬间目录证据: `{"new_output_count": 2, "new_outputs_sample": ["000990.ldb", "000991.ldb"], "retained_pre_count": 36, "sst_count_at_kill_watch": 38}`

## 总结

通过 **9/9** 项；总体结论: **全部判据通过**。

复现命令:

```sh
.venv/bin/python verify/audit_acceptance.py --scale full
# 快速冒烟:
.venv/bin/python verify/audit_acceptance.py --scale smoke
```

机器可读结果见 `verify/acceptance-report.json`；崩溃 worker 日志在运行目录
`crash-control/attempt-*/worker.log`（默认 `$TMPDIR/plyvel-audit-acceptance`）。
