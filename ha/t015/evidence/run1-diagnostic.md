# T015 行版本接管演练证据

- 时间(UTC): 2026-12-11T20:40:52.093436Z -> 2026-12-11T20:43:36.107557Z
- OLD=10.4.3.2 NEW=10.4.3.3
- 裁决: **FAIL** (5/10 通过)

- [FAIL] C2a 早先 v1 组在严格 v2 目标上无人领取（总数正确但组饿死） — `{"seed_outputs":0,"seed_active":24,"backlog":{"1":24,"2":71},"locker_versions":[]}`
- [PASS] 诊断 朴素放宽谓词使同一批同时被旧(=1)与新(IN(1,2))视为可领 — `{"old_strict":24,"naive_wide":95,"overlap":24}`
- [FAIL] C4 处理者未就绪时被实际调用并重试，但不产生任何成功回执 — `{"attempts":0,"outputs":0}`
- [FAIL] C2/C3 合规 v1 旧工作由旧代 locker 恰好各完成一次（24/24，无重复） — `{"keys":0,"max_exec":0,"total_exec":0,"versions":[],"rows_finished":false,"early_receipts":0}`
- [FAIL] C3 回退批次由旧版本按自己的标志自然结束 — `{"keys":0,"max_exec":0,"total_exec":0,"versions":[]}`
- [PASS] C2 接管路径：新代领取 v1 行时原子改盖为有效版本 2，且每件一次 — `{"keys":12,"max_exec":1,"total_exec":12,"versions":[2],"final_flags":{"2":12}}`
- [PASS] C6 双版本重叠窗口：同一批只产生唯一产物，exec_count 全为 1 — `{"keys":16,"max_exec":1,"total_exec":16,"versions":[2]}`
- [PASS] C1 三路独立生产者持续提交两个独立数据库且零提交错误 — `{"old":{"committed":643,"ok":643,"failed":0,"versions":{"1":643}},"new":{"committed":643,"ok":643,"failed":0,"versions":{"2":643}},"mix":{"committed":802,"ok":802,"failed":0,"versions":{"1":401,"2":401}}}`
- [PASS] C5 健康短写 P95 涨幅 < 60 ms 且零失败 — `{"baseline":{"count":150,"failures":0,"p50":0.31,"p95":0.593,"p99":0.964,"max":1.742},"load":{"count":3017,"failures":0,"p50":0.706,"p95":2.283,"p99":4.843,"max":18.703},"p95_delta_ms":1.69}`
- [FAIL] 进程角色全部干净退出（writer/locker 平滑停止） — `[{"label":"locker-old-v1","pid":38,"started_at_s":0.46,"exit":1},{"label":"locker-new-strict-v2","pid":40,"started_at_s":0.46,"exit":1},{"label":"locker-new-legacy-v1","pid":52,"started_at_s":11.49,"exit":1},{"label":"locker-new-legacy-v1-restart","pid":67,"started_at_s":148.93,"exit":1}]`

## 健康短写 P95

| 窗口 | n | failures | p50 ms | p95 ms | p99 ms | max ms |
| --- | --- | --- | --- | --- | --- | --- |
| baseline | 150 | 0 | 0.31 | 0.593 | 0.964 | 1.742 |
| load | 3017 | 0 | 0.706 | 2.283 | 4.843 | 18.703 |

P95 涨幅: **1.69 ms** (阈值 < 60 ms)

## 生产者提交

```json
{
  "old": {
    "committed": 643,
    "ok": 643,
    "failed": 0,
    "versions": {
      "1": 643
    }
  },
  "new": {
    "committed": 643,
    "ok": 643,
    "failed": 0,
    "versions": {
      "2": 643
    }
  },
  "mix": {
    "committed": 802,
    "ok": 802,
    "failed": 0,
    "versions": {
      "1": 401,
      "2": 401
    }
  }
}
```

## 批次结果

```json
{
  "seed": {
    "size": 24,
    "version": 1,
    "db": "NEW",
    "keys": 0,
    "max_exec": 0,
    "total_exec": 0,
    "versions": []
  },
  "rb-old": {
    "size": 12,
    "version": 1,
    "db": "NEW"
  },
  "rb-take": {
    "size": 12,
    "version": 1,
    "db": "NEW"
  },
  "rb-over": {
    "size": 16,
    "version": 1,
    "db": "NEW",
    "overlap": true
  }
}
```

## 终态

```json
{
  "OLD": {
    "que_jobs_total": 1044,
    "active": 1044,
    "finished": 0,
    "output_scopes": [],
    "duplicate_output_keys": 0
  },
  "NEW": {
    "que_jobs_total": 1108,
    "active": 0,
    "finished": 1108,
    "output_scopes": [
      {
        "scope": "health:new",
        "keys": 1044,
        "max_exec": 1
      },
      {
        "scope": "rb-old",
        "keys": 12,
        "max_exec": 1
      },
      {
        "scope": "rb-over",
        "keys": 16,
        "max_exec": 1
      },
      {
        "scope": "rb-take",
        "keys": 12,
        "max_exec": 1
      },
      {
        "scope": "seed",
        "keys": 24,
        "max_exec": 1
      }
    ],
    "duplicate_output_keys": 0
  }
}
```
