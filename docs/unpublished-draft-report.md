# 未发布草稿：标签不合规记录

本文件记录一次**因标签不合规而未发布**的导出尝试。安全导出闸门拒绝了草稿，
未生成任何发布产物，原始草稿与既有产物均保持原样。

## 1. 被拒草稿

- 源文件：`configs/services/draft-unsupported-tag.yaml`
- 准入清单：`configs/manifests/billing-consumer.yaml`
- 期望目标：`out/draft-unsupported-tag.yaml`（**未创建**）
- 发布状态：`published = false`

草稿在新编辑器中引入了消费端尚未准入的自定义标签 `!vault-ref`：

```yaml
service: billing-draft
version: 13
credentials:
  api_key: !vault-ref kv/data/billing#api_key   # 第 4 行
  rotation_days: 30
```

## 2. 可定位的问题输出

文本形式（`ValidationReport.render_text()`）：

```text
configs/services/draft-unsupported-tag.yaml: rejected with 1 problem(s)
  - [tag_not_allowed] tag '!vault-ref' is not in the consumer's allow-list
    (tag=!vault-ref) at draft-unsupported-tag.yaml, line 4, column 12
```

结构化形式（`ValidationReport.to_dict()` / CLI `--json`）：

```json
{
  "source": "configs/services/draft-unsupported-tag.yaml",
  "ok": false,
  "problem_count": 1,
  "problems": [
    {
      "code": "tag_not_allowed",
      "message": "tag '!vault-ref' is not in the consumer's allow-list",
      "file": "draft-unsupported-tag.yaml",
      "line": 4,
      "column": 12,
      "tag": "!vault-ref"
    }
  ]
}
```

定位坐标为 1 起始：问题位于 `draft-unsupported-tag.yaml` 第 4 行第 12 列，
正是 `!vault-ref` 标签出现的位置。

## 3. 判定依据（重新加载 + 实际核对）

该结论不是基于源文本的字符串匹配，而是经过完整流水线：

1. 用 `AdmissionLoader` 安全解析，`!vault-ref` 被包装为惰性 `CustomTag`，
   未执行任何标签逻辑。
2. 经 `AdmissionDumper` 序列化后**重新加载**，确认往返对象一致。
3. 对重载文本的表示树做标签准入核对：`!vault-ref` 既非 YAML 标准标签，
   也不在清单的 `allowed_tags`（仅 `!secret`、`!endpoint`）中，判定
   `tag_not_allowed`。
4. 因核对失败，发布步骤被跳过，未调用原子写入。

## 4. 原件保留确认

- 源草稿 `configs/services/draft-unsupported-tag.yaml` 字节级未改动。
- 输出目录 `out/` 中不存在该草稿的任何产物。
- 若目标路径此前已有文件，失败运行也不会覆盖它（仅在成功时 `os.replace`）。

## 5. 整改路径（任选其一后重新导出）

- 在 `billing-consumer.yaml` 的 `allowed_tags` 中登记 `"!vault-ref"`，并确认
  消费端确实能解释该标签及其载荷类型；或
- 将该值改写为已准入的标签（例如改用 `!secret`），或在不需要标签时改为
  普通标量。

整改后重新运行导出；仅当标签准入与实际类型核对全部通过，草稿才会发布。

---

## 附：旧类型解释草稿同样被拦

另一份遗留草稿 `configs/services/draft-legacy-python-tag.yaml` 使用旧的
`!!python/object/apply:os.system` 标签，在安全解析阶段即被硬拒绝：

```text
[unsafe_or_invalid_yaml] python-specific tag
'tag:yaml.org,2002:python/object/apply:os.system' is not allowed in safe export
at draft-legacy-python-tag.yaml, line 4, column 10
```

该错误证明旧的 Python 类型解释不会被构造成对象；草稿同样未发布、原件保留。
