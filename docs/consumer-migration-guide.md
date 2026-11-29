# 安全导出与准入指南（面向旧版消费端）

本指南面向仍按**旧类型解释**读取 YAML 的已登记配置服务（即历史上使用
`yaml.Loader` / `!!python/...` 标签的消费端），说明新的安全导出阶段如何工作、
准入清单（allow-list）如何决定最终产物，以及在新编辑器中使用自定义标签时需要
遵守的约定。

## 1. 背景与问题

- 部分已登记服务仍依赖旧的不安全加载器，它会把 `!!python/...` 之类的标签
  直接构造成 Python 对象，存在任意代码执行风险。
- 新编辑器会产生应用自定义标签（例如 `!secret`、`!endpoint`）。这些标签
  本身不执行任何逻辑，但只有被消费端**准入**后才允许出现在发布产物中。
- 因此在“编辑 → 导出 → 发布”之间增加一道安全导出闸门：只发布通过消费端
  准入清单核对的产物。

## 2. 准入清单（Admission Manifest）

每个消费端维护一份 YAML 清单（示例见
`configs/manifests/billing-consumer.yaml`），包含两类相互独立的门：

- `allowed_tags`：消费端能够理解的显式标签。YAML 1.1 标准核心标签
  （`str/int/float/bool/null/seq/map/...`）始终放行，无需列出。
- `allowed_types`：对**重新加载后的实际对象**做类型核对时允许的 Python
  类型。即使标签被放行，其构造出的具体值类型也必须在清单内。
- `allow_custom_tags: false` 时，未在 `allowed_tags` 中列出的自定义标签
  一律拒绝。

清单本身用 `yaml.SafeLoader` 解析，因此清单不可能触发对象构造。

## 3. 导出阶段做了什么

`secure_export.export_configuration(source, destination, policy)` 依次执行：

1. **安全解析**：用 `AdmissionLoader`（基于 `SafeLoader`）解析源文件。
   - `!!python/...` 标签直接抛出带行列号的构造错误，绝不构造对象。
   - 其它自定义标签被包装成惰性的 `CustomTag(tag, value, line, column)`，
     不执行标签逻辑，仅保留载荷供后续核对。
2. **序列化 + 重新加载**：用 `AdmissionDumper` 输出 YAML，再用
   `AdmissionLoader` 重新加载，并断言重载对象与原对象相等（真实往返，
   而非假设结构一致）。
3. **实际类型核对**：递归检查重载对象的每个值，类型不在 `allowed_types`
   内即记录 `type_not_allowed`。
4. **标签准入核对**：遍历重载文本的表示树，标签不在 `allowed_tags` /
   标准标签集合内即记录 `tag_not_allowed`，并附带源文件行列号。
5. **锚点共享含义对照**：见下一节。
6. **原子发布**：仅当全部通过才写入目标文件（先写临时文件再 `os.replace`）。
   失败时不发布，源文件与既有目标文件均保持原样。

## 4. 普通锚点的共享含义（含 merge 对照）

闸门对每个锚点输出一条对照记录，区分两种语义：

| 写法 | 语义 | `shared_identity_preserved` |
| --- | --- | --- |
| 普通别名 `a: &x {...}` 后 `b: *x` | 别名与锚点指向**同一个对象** | `true` |
| 合并键 `<<: *x` | 把锚点的键值**复制**进新映射，不共享对象 | `false` |

判断方式：普通别名在构造后会让同一容器对象被访问多次（按 `id()` 计重），
合并键则产生独立副本。导出会在**重新加载后的对象**上复算同一结构，确认
共享模式在往返后保持一致。示例：

```text
anchor limits: 2 alias(es), shared=True    # 普通 *limits 别名
anchor defaults: 2 alias(es), shared=False # <<: *defaults 合并键
```

## 5. 验证失败时能拿到什么

失败不会抛掉上下文，而是返回 `ValidationReport`，每个 `Problem` 含：

- `code`：机器可读错误码，如 `tag_not_allowed`、`type_not_allowed`、
  `unsafe_or_invalid_yaml`、`roundtrip_mismatch`。
- `message`：人类可读说明。
- `file` / `line` / `column`：1 起始的可定位坐标。
- `tag`：涉及的标签（如适用）。

也可调用 `report.render_text()` 得到可读文本，或 `report.to_dict()` /
CLI 的 `--json` 得到机器可读结果。原始文件始终原样保留。

## 6. 命令行用法

```sh
.venv/bin/python -m secure_export \
  --manifest configs/manifests/billing-consumer.yaml \
  --output-dir out \
  configs/services/billing-service.yaml \
  configs/services/inventory-service.yaml
```

- 全部准入并发布：退出码 `0`。
- 任一文件被拒绝：退出码 `1`，被拒文件不会出现在输出目录，CI 可据此阻断发布。
- 加 `--json` 输出结构化报告（含锚点对照）。

## 7. 旧消费端迁移建议

1. 把加载入口从 `yaml.load(..., Loader=yaml.Loader)` 切换到
   `AdmissionLoader`（或至少 `yaml.SafeLoader`），停止接受 `!!python/...`。
2. 在准入清单中显式声明本服务真正理解的自定义标签与其载荷类型。
3. 新标签先在清单登记，再在编辑器使用；未登记标签会让导出停在草稿阶段。
4. 依赖“同一对象”语义的地方使用普通别名；需要合并默认值时使用 `<<`，
   并知悉其复制语义（不要假设合并后仍共享同一可变对象）。
