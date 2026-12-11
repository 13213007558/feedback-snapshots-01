# T015 行版本接管演练证据

- 时间(UTC): 2026-12-11T20:51:31.362984Z -> 2026-12-11T20:52:11.114810Z
- OLD=10.4.2.2 NEW=10.4.2.3
- 裁决: **PASS** (11/11 通过)

- [PASS] C2a 早先 v1 组在严格 v2 目标上无人领取（总数正确但组饿死） — `{"seed_outputs":0,"seed_active":24,"backlog":{"1":24},"locker_versions":[2]}`
- [PASS] 诊断 朴素放宽谓词使同一批同时被旧(=1)与新(IN(1,2))视为可领 — `{"old_strict":24,"naive_wide":24,"overlap":24}`
- [PASS] C4 处理者未就绪时被实际调用并重试，但不产生任何成功回执 — `{"attempts":962,"outputs":0}`
- [PASS] C2/C3 合规 v1 旧工作由旧代 locker 恰好各完成一次（24/24，无重复） — `{"keys":24,"max_exec":1,"total_exec":24,"versions":[1],"rows_finished":true,"early_receipts":0}`
- [PASS] C3 回退批次由旧版本按自己的标志自然结束 — `{"keys":12,"max_exec":1,"total_exec":12,"versions":[1]}`
- [PASS] C2 接管路径：新代领取 v1 行时原子改盖为有效版本 2，且每件一次 — `{"keys":12,"max_exec":1,"total_exec":12,"versions":[2],"final_flags":{"2":12}}`
- [PASS] C6 双版本重叠窗口：同一批只产生唯一产物，exec_count 全为 1 — `{"keys":16,"max_exec":1,"total_exec":16,"versions":[1]}`
- [PASS] C3 两路连续健康流在各自独立库由对应世代 locker 自然排空且无重复执行 — `{"OLD":{"expected":246,"present":246,"missing_sample":[],"duplicate_executions":0},"NEW":{"expected":245,"present":245,"missing_sample":[],"duplicate_executions":0}}`
- [PASS] C1 三路独立生产者持续提交两个独立数据库且零提交错误 — `{"old":{"committed":151,"ok":151,"failed":0,"versions":{"1":151}},"new":{"committed":151,"ok":151,"failed":0,"versions":{"2":151}},"mix":{"committed":189,"ok":189,"failed":0,"versions":{"1":95,"2":94}}}`
- [PASS] C5 健康短写 P95 涨幅 < 60 ms 且零失败 — `{"baseline":{"count":150,"failures":0,"p50":0.249,"p95":0.682,"p99":1.444,"max":1.474},"load":{"count":768,"failures":0,"p50":0.624,"p95":0.915,"p99":1.355,"max":1.896},"p95_delta_ms":0.233}`
- [PASS] 进程角色全部干净退出（writer/locker 平滑停止） — `[]`

## 健康短写 P95

| 窗口 | n | failures | p50 ms | p95 ms | p99 ms | max ms |
| --- | --- | --- | --- | --- | --- | --- |
| baseline | 150 | 0 | 0.249 | 0.682 | 1.444 | 1.474 |
| load | 768 | 0 | 0.624 | 0.915 | 1.355 | 1.896 |

P95 涨幅: **0.233 ms** (阈值 < 60 ms)

## 生产者提交

```json
{
  "old": {
    "committed": 151,
    "ok": 151,
    "failed": 0,
    "versions": {
      "1": 151
    }
  },
  "new": {
    "committed": 151,
    "ok": 151,
    "failed": 0,
    "versions": {
      "2": 151
    }
  },
  "mix": {
    "committed": 189,
    "ok": 189,
    "failed": 0,
    "versions": {
      "1": 95,
      "2": 94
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
    "keys": 24,
    "max_exec": 1,
    "total_exec": 24,
    "versions": [
      1
    ]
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
    "que_jobs_total": 246,
    "active": 0,
    "finished": 246,
    "output_scopes": [
      {
        "scope": "health:old",
        "keys": 246,
        "max_exec": 1
      }
    ],
    "duplicate_output_keys": 0
  },
  "NEW": {
    "que_jobs_total": 309,
    "active": 0,
    "finished": 309,
    "output_scopes": [
      {
        "scope": "health:new",
        "keys": 245,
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
