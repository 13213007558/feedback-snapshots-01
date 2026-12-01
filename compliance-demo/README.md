# check-jsonschema 合规依赖版本演示

发布组把两次 `check-jsonschema` 的结果放进同一份合规报表。输入文件没有变，
但校验结论可能因为主 schema、下游 `$ref` 引用或缓存重验证而改变。仅记录
“同一个 URL + 缓存命中”不足以证明两次用的是同一份规则内容。

本演示用**纯内存传输**（无任何真实网络）让同一个共享子规则 URL 交替返回两个
版本，配合 check-jsonschema 真实的 mtime 缓存逻辑，给出一份可对比的依赖版本
记录：同一次校验中的每份输入都能关联到实际参与校验的规则字节（sha256）。

## 目录结构

- `rules/main-rule.json` — 主规则，四个 run 中字节完全不变（同 sha256）。
- `rules/shared-name-rule-v1.json` / `shared-name-rule-v2.json` — 共享子规则的
  两个版本，`$id` 与 URL 完全相同，只有约束内容不同（v2 增加 `maxLength`、
  `pattern`）。
- `instances/record-a.json` — 两个版本下都通过。
- `instances/record-b.json` — v1 通过，v2 在 `$.name` 上失败。
- `lib/transport.py` — 内存 HTTP 传输，按脚本返回 `(内容版本, Last-Modified)`，
  记录每次响应的 sha256；响应头用大小写不敏感字典，行为对齐真实 requests。
- `lib/runner.py` — 把传输和缓存目录注入 check-jsonschema，再以库方式调用其
  真实 CLI，捕获 text/json 输出与退出码。
- `lib/report.py` — 生成 JSON/Markdown 报告，并独立用相同规则字节复算一次，
  把失败归因到具体子规则 URL 与关键字。
- `run_demo.py` — 编排四个 run。
- `tests/` — pytest 测试（含未打补丁 CLI 的原生退出语义基线）。

## 四个 run 的叙事

主规则 URL 与子规则 URL 在所有 run 中都不变；变的只是内存中返回的字节和
`Last-Modified` 头。

| Run | 子规则响应字节 | 响应 Last-Modified | 缓存事件 | 实际生效 | 退出码 |
|-----|----------------|--------------------|----------|----------|--------|
| 1 | v1 | v1 旧日期 | miss:downloaded | v1 | 0 |
| 2 | **v2** | **v1 旧日期** | revalidate:unchanged（命中） | v1 | 0 |
| 3 | v2 | v2 新日期 | revalidate:content-changed | v2 | 1 |
| 4 | v1 | v2 新日期 | revalidate:unchanged（命中） | v2 | 1 |

- Run 2 证明“相同 URL + 缓存命中”无法证明内容同版：服务端实际返回了 v2 字节，
  但因 `Last-Modified` 没变旧，check-jsonschema 判定命中、继续用缓存里的 v1。
  报告同时记录“本次响应 sha256”和“实际生效 sha256”，两者不同。
- Run 3 安排一次真正生效的重验证：更新的 `Last-Modified` 触发缓存重写，v2
  生效，`record-b.json` 因 `maxLength`/`pattern` 失败，`record-a.json` 仍通过。
- Run 4 再交替回 v1 字节但保持新日期，缓存依旧命中、v2 继续生效，强化“URL
  相同不代表内容相同”。

每个 run 都用**同一条命令、一次调用逐个校验两份文件**；任一文件失败即返回 1，
保持 check-jsonschema 原有退出语义。

## 运行

```bash
# 在仓库根目录的虚拟环境中
cd compliance-demo
python3 run_demo.py
python3 -m pytest tests/ -q
```

产物：

- `output/compliance-report.json` — 机器可读的完整记录（环境版本、输入指纹、
  规则注册表、逐 run 缓存事件/响应哈希/生效哈希/逐文件结果与失败归因）。
- `output/compliance-report.md` — 人读对比报告。

## 报告如何关联“实际使用的规则内容”

- 每次内存 GET 都记录 `label + sha256 + Last-Modified`，不依赖 URL 推断版本。
- 缓存目录在每个 run 前后各做一次快照，按 URL→缓存文件名映射读取磁盘字节并
  计算 sha256，区分“下载/命中/内容变更”。
- “实际生效子规则”以缓存中真正被解析的字节为准；报告再用这份字节独立构建
  jsonschema 校验器复算，结果与 check-jsonschema 的 JSON 输出互相印证。
- 失败项带有 `json_path`、`keyword` 和 `rule_source`，可直接定位到
  `shared-name-rule.json` 的 v2 关键字，而不是主规则。

## 设计边界

- 不修改 `src/check_jsonschema` 任何代码；注入只在 `_patched_runtime` 上下文
  内生效，退出即还原。
- 缓存目录通过临时目录重定向，避免写入用户真实 `~/Library/Caches`。
- 为让 mtime 判定确定可复现，演示在每个 run 后把缓存文件 mtime 对齐到本次
  响应的 `Last-Modified`（真实环境里这等价于文件随下载时间自然更新）。
