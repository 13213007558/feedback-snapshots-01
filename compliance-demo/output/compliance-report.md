# check-jsonschema 合规对比报告

Associate every validated input with the exact rule bytes used, including cached downstream $ref content. Same URL and a cache hit do not prove identical content; sha256 content hashes do.

## 环境与命令

```
check-jsonschema --schemafile https://rules.invalid/compliance/main-rule.json /Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/57053/workspace/compliance-demo/instances/record-a.json /Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/57053/workspace/compliance-demo/instances/record-b.json
```
- python: `3.12.11`
- platform: `macOS-26.5.2-arm64-arm-64bit`
- check-jsonschema: `0.39.0`
- jsonschema: `4.26.0`
- referencing: `0.37.0`
- requests: `2.34.2`
- click: `8.5.1`
- cache_root: `/tmp/claude-501/cjs-compliance-cache-6j1pyaek`

## 输入指纹

- `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/57053/workspace/compliance-demo/instances/record-a.json` — `5b34958ed0c3567ab8846dfef5010f11f4a25cae775faa1302aacce57389e871`
- `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/57053/workspace/compliance-demo/instances/record-b.json` — `0a2ddd0cee4c0f9749eb8cf2614b6496070c62a3fa0d7ff721765a7e2492ce12`

## 规则内容版本

- 主规则 `https://rules.invalid/compliance/main-rule.json` sha256 `bebefe0e771a37f76710ba77d960fe5ef675c5fc9c7411dd5e9e3dcc217cb683` (全程不变)
- 子规则 shared-name-rule-v1 `https://rules.invalid/compliance/shared-name-rule.json` sha256 `03447e0341e15aa93afb65980edb0b2e29560577b35bc412167d2c642b14f91e` Last-Modified `Mon, 01 Jan 2024 00:00:00 GMT` 关键字 ['description', 'minLength', 'title', 'type']
- 子规则 shared-name-rule-v2 `https://rules.invalid/compliance/shared-name-rule.json` sha256 `50fe3e0753a8664829e71f9a71e01f9f20e16294669868a30d435f58b2263f05` Last-Modified `Thu, 01 Jan 2026 00:00:00 GMT` 关键字 ['description', 'maxLength', 'minLength', 'pattern', 'title', 'type']

## 逐次校验

### Run 1 — Cold start: v1 downloaded and cached

- 缓存事件 `https://rules.invalid/compliance/main-rule.json`: **miss:downloaded** before `none` → after `bebefe0e771a`
- 缓存事件 `https://rules.invalid/compliance/shared-name-rule.json`: **miss:downloaded** before `none` → after `03447e0341e1`
- 本次子规则响应顺序: shared-name-rule-v1(`03447e0341e1`, Mon, 01 Jan 2024 00:00:00 GMT), shared-name-rule-v1(`03447e0341e1`, Mon, 01 Jan 2024 00:00:00 GMT)
- 实际生效子规则: **shared-name-rule-v1** `03447e0341e15aa93afb65980edb0b2e29560577b35bc412167d2c642b14f91e`
- 命令退出码: **0**
- `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/57053/workspace/compliance-demo/instances/record-a.json`: 通过
- `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/57053/workspace/compliance-demo/instances/record-b.json`: 通过

### Run 2 — Revalidation without change: v2 bytes are answered with v1's old Last-Modified, so the cache hits and v1 stays effective

- 缓存事件 `https://rules.invalid/compliance/main-rule.json`: **revalidate:unchanged** before `bebefe0e771a` → after `bebefe0e771a`
- 缓存事件 `https://rules.invalid/compliance/shared-name-rule.json`: **revalidate:unchanged** before `03447e0341e1` → after `03447e0341e1`
- 本次子规则响应顺序: shared-name-rule-v2(`50fe3e0753a8`, Mon, 01 Jan 2024 00:00:00 GMT), shared-name-rule-v2(`50fe3e0753a8`, Mon, 01 Jan 2024 00:00:00 GMT)
- 实际生效子规则: **shared-name-rule-v1** `03447e0341e15aa93afb65980edb0b2e29560577b35bc412167d2c642b14f91e`
- 命令退出码: **0**
- `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/57053/workspace/compliance-demo/instances/record-a.json`: 通过
- `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/57053/workspace/compliance-demo/instances/record-b.json`: 通过

### Run 3 — Revalidation with newer Last-Modified: v2 content takes effect

- 缓存事件 `https://rules.invalid/compliance/main-rule.json`: **revalidate:unchanged** before `bebefe0e771a` → after `bebefe0e771a`
- 缓存事件 `https://rules.invalid/compliance/shared-name-rule.json`: **revalidate:content-changed** before `03447e0341e1` → after `50fe3e0753a8`
- 本次子规则响应顺序: shared-name-rule-v2(`50fe3e0753a8`, Thu, 01 Jan 2026 00:00:00 GMT), shared-name-rule-v2(`50fe3e0753a8`, Thu, 01 Jan 2026 00:00:00 GMT)
- 实际生效子规则: **shared-name-rule-v2** `50fe3e0753a8664829e71f9a71e01f9f20e16294669868a30d435f58b2263f05`
- 命令退出码: **1**
- `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/57053/workspace/compliance-demo/instances/record-a.json`: 通过
- `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/57053/workspace/compliance-demo/instances/record-b.json`: 失败 — $.name maxLength (https://rules.invalid/compliance/shared-name-rule.json); $.name pattern (https://rules.invalid/compliance/shared-name-rule.json)

### Run 4 — Alternating back: v1 bytes are answered with v2's Last-Modified, the cache hits again and v2 remains effective

- 缓存事件 `https://rules.invalid/compliance/main-rule.json`: **revalidate:unchanged** before `bebefe0e771a` → after `bebefe0e771a`
- 缓存事件 `https://rules.invalid/compliance/shared-name-rule.json`: **revalidate:unchanged** before `50fe3e0753a8` → after `50fe3e0753a8`
- 本次子规则响应顺序: shared-name-rule-v1(`03447e0341e1`, Thu, 01 Jan 2026 00:00:00 GMT), shared-name-rule-v1(`03447e0341e1`, Thu, 01 Jan 2026 00:00:00 GMT)
- 实际生效子规则: **shared-name-rule-v2** `50fe3e0753a8664829e71f9a71e01f9f20e16294669868a30d435f58b2263f05`
- 命令退出码: **1**
- `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/57053/workspace/compliance-demo/instances/record-a.json`: 通过
- `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/57053/workspace/compliance-demo/instances/record-b.json`: 失败 — $.name maxLength (https://rules.invalid/compliance/shared-name-rule.json); $.name pattern (https://rules.invalid/compliance/shared-name-rule.json)

## 关键结论

- Run 2: the sub-rule URL answered with different bytes (served sha256 50fe3e0753a8...) but the cache stayed a hit (revalidate:unchanged); check-jsonschema evaluated the cached v1 bytes (03447e0341e1...). URL + cache hit alone cannot prove same content.
- Run 3: a newer Last-Modified forced revalidate:content-changed and v2 bytes took effect. /Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/57053/workspace/compliance-demo/instances/record-b.json then failed at $.name on keyword 'maxLength' from https://rules.invalid/compliance/shared-name-rule.json; the other file passed.
- The main rule bytes are identical (same sha256) in every run; only the shared downstream sub-rule changed, yet the validation verdict changed.
- Every run uses one check-jsonschema command over both files; exit code 1 is returned only when at least one file fails, preserving normal semantics.
