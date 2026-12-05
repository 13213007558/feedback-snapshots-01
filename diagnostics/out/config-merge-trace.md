# 配置合并与初始化命令追踪（trace-only）

- 生成时间：2026-12-05T16:44:27+00:00
- Ruby 3.3.12；redis-client 0.31.0
- 库文件：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261206-0000/jobs/57278/workspace/lib/redis_client.rb`
- 本追踪不建立任何网络连接，只调用真实的 `RedisClient::Config` / `SentinelConfig` 合并逻辑与 `connection_prelude`。

## 轨迹 1：plain_config_merge

```json
{
  "trace_kind": "plain_config_merge",
  "declared_inputs": {
    "call": "RedisClient.config(url: ..., db: ...)",
    "url": "redis://127.0.0.1:16379/2",
    "explicit_db": null
  },
  "url_config_sources": {
    "scheme": "redis",
    "ssl": false,
    "host": "127.0.0.1",
    "port": 16379,
    "uri_path": "/2",
    "uri_query": null,
    "url_db": 2,
    "db_from": "url_path_segment",
    "username_present": false,
    "password_present": false
  },
  "merge_decisions": [
    "Config#initialize 收到 url 后构造 URLConfig；关键字 db 默认 nil，执行 db ||= url_config.db",
    "调用方显式传入 db（非 nil）时，URL 解析出的 db 不会覆盖它",
    "Common#initialize 执行 @db = Integer(db || 0)；仅当 @db != 0 时 connection_prelude 追加 SELECT"
  ],
  "merged_config": {
    "db": 2,
    "host": "127.0.0.1",
    "port": 16379,
    "server_key": [
      null,
      "127.0.0.1",
      16379
    ],
    "server_url": "redis://127.0.0.1:16379/2",
    "protocol": 3,
    "sentinel": false
  },
  "db_decision_source": "url_db_path_or_query",
  "expected_init_commands": [
    [
      "HELLO",
      "3"
    ],
    [
      "SELECT",
      "2"
    ]
  ]
}
```

**库将生成的初始化命令**：
```text
HELLO 3
SELECT 2
```

## 轨迹 2：plain_config_merge

```json
{
  "trace_kind": "plain_config_merge",
  "declared_inputs": {
    "call": "RedisClient.config(url: ..., db: ...)",
    "url": "redis://127.0.0.1:16379/2",
    "explicit_db": 7
  },
  "url_config_sources": {
    "scheme": "redis",
    "ssl": false,
    "host": "127.0.0.1",
    "port": 16379,
    "uri_path": "/2",
    "uri_query": null,
    "url_db": 2,
    "db_from": "url_path_segment",
    "username_present": false,
    "password_present": false
  },
  "merge_decisions": [
    "Config#initialize 收到 url 后构造 URLConfig；关键字 db 默认 nil，执行 db ||= url_config.db",
    "调用方显式传入 db（非 nil）时，URL 解析出的 db 不会覆盖它",
    "Common#initialize 执行 @db = Integer(db || 0)；仅当 @db != 0 时 connection_prelude 追加 SELECT"
  ],
  "merged_config": {
    "db": 7,
    "host": "127.0.0.1",
    "port": 16379,
    "server_key": [
      null,
      "127.0.0.1",
      16379
    ],
    "server_url": "redis://127.0.0.1:16379/7",
    "protocol": 3,
    "sentinel": false
  },
  "db_decision_source": "caller_explicit_db_kwarg_wins",
  "expected_init_commands": [
    [
      "HELLO",
      "3"
    ],
    [
      "SELECT",
      "7"
    ]
  ]
}
```

**库将生成的初始化命令**：
```text
HELLO 3
SELECT 7
```

## 轨迹 3：sentinel_config_merge

```json
{
  "trace_kind": "sentinel_config_merge",
  "declared_inputs": {
    "call": "RedisClient.sentinel(sentinels: [...], name: ..., url: ...)",
    "sentinels": [
      "redis://127.0.0.1:26379"
    ],
    "monitor_name": "diag-master",
    "url": "redis://diag-declared-master.invalid:6379/5",
    "explicit_db": null
  },
  "url_config_sources": {
    "scheme": "redis",
    "host": "diag-declared-master.invalid",
    "port": 6379,
    "uri_path": "/5",
    "url_db": 5,
    "ssl": false,
    "note": "SentinelConfig 只从 url 提取 username/password/db/ssl；url 的 host/port 不参与主节点拨号（name 已显式给出）"
  },
  "sentinel_endpoint_url": {
    "host": "127.0.0.1",
    "port": 26379
  },
  "merge_decisions": [
    "SentinelConfig#initialize: client_config = {url 派生的 username/password/db/ssl}.compact.merge(调用方 kwargs)，显式 db 优先",
    "本场景未传显式 db，合并结果 db = URL 路径段 5，并写入 @client_config",
    "super(**client_config) 使 SentinelConfig 自身 @db = 5；RedisClient#connect 用该 config 生成 HELLO/SELECT 5/ROLE",
    "每个 Sentinel 控制连接由 Config.new(**@sentinel_client_config, **@extra_config, url: sentinel) 构造，@extra_config 的 db: nil 覆盖 db=5 → 控制连接 db=0、无 SELECT",
    "resolve_master 用 SENTINEL get-master-addr-by-name 的回复构造 Config.new(host:, port:, **@client_config)，其 db 同为 5；实际拨号目标取该发现结果，而非声明 URL 的主机",
    "重连时 SentinelConfig#retry_connecting? 先 reset 清空 memoized 解析结果，再重新发现地址"
  ],
  "merged_sentinel_config": {
    "db": 5,
    "name": "diag-master",
    "sentinel": true,
    "expected_init_commands_for_master_client": [
      [
        "HELLO",
        "3"
      ],
      [
        "SELECT",
        "5"
      ],
      [
        "ROLE"
      ]
    ]
  },
  "sentinel_control_connections": [
    {
      "url": "redis://127.0.0.1:26379",
      "host": "127.0.0.1",
      "port": 26379,
      "db": 0,
      "server_key": [
        null,
        "127.0.0.1",
        26379
      ],
      "prelude": [
        [
          "HELLO",
          "3"
        ]
      ],
      "note": "Sentinel 控制连接：SentinelConfig 用 @extra_config(db: nil) 覆盖合并后的 db，归一化为 0，不发送 SELECT"
    }
  ],
  "db_decision_source": "url_path_segment_db_carried_through_sentinel_merge"
}
```

**库将生成的初始化命令**：
```text
HELLO 3
SELECT 5
ROLE
```

## 断言

- ✅ `T1` S1 URL /2 -> db 2
- ✅ `T2` S1 prelude SELECT 2
- ✅ `T3` S2 显式 db 7 覆盖 URL db 2
- ✅ `T4` S2 prelude SELECT 7
- ✅ `T5` S3 Sentinel 合并 db 5
- ✅ `T6` S3 主客户端 prelude 含 SELECT 5 与 ROLE
- ✅ `T7` S3 Sentinel 控制连接 db 0 且无 SELECT
