# 离线 wheel / sdist 文件名审计原型

面向隔离（air-gapped）环境的发布包整理场景。两个 wheel 可能同名同版、却面向不同
运行目标；本原型沿 `packaging` 已有的文件名解析能力，给出一份**可离线复算**的证明，
并明确划分两类结论的证据来源。

- 文件名层：只调用 `packaging.utils.parse_wheel_filename` /
  `parse_sdist_filename`、`packaging.tags.parse_tag` 等公开函数，不读取任何字节。
- 归档层：在需要合并记录时才打开原文件，计算 SHA-256、读取 `.dist-info/WHEEL`
  的 `Tag:` 行、sdist 的 `PKG-INFO`/`METADATA`。

## 运行

```bash
# 重新生成 fixtures 并打印 Markdown 证明报告（不联网）
python examples/offline_wheel_audit/run_audit.py

# 运行原型自带测试
python -m pytest examples/offline_wheel_audit/tests -q
```

## 目录

- `offline_wheel_audit/records.py`：文件名 → 规范化身份、版本、build、展开标签。
- `offline_wheel_audit/build.py`：PEP 427 build 标号回查与同身份内优先级。
- `offline_wheel_audit/compat.py`：压缩标签展开 + 对显式目标环境的离线兼容判定。
- `offline_wheel_audit/inspect.py`：必须打开原文件才能做的核对（哈希、名实是否相符）。
- `offline_wheel_audit/dedup.py`：跨目录同名记录的合并/保留决策。
- `make_fixtures.py`：用标准库造两个发布目录和真实 wheel/sdist（含名实不符样本）。
- `run_audit.py`：串起全部能力，输出分节证明报告。

## 仅凭文件名就能核对的结论

- 规范化项目名（`_`/`.` 统一为 `-`）与 PEP 440 版本（含可选 build 段）。
- wheel 与 sdist 之分；sdist 文件名**没有**兼容标签，无法判断运行目标。
- 文件名自我声明的全部兼容标签，压缩标签集可经 `parse_tag` 展开成笛卡尔积。
- 同一身份下 build 标号的先后，以及不同目标标签对应的多个共存文件名。

注意：兼容标签本就是 wheel 文件名的一段，因此**完整文件名相同 ⇒ 解析出的标签必然
相同**。同名同版却面向不同目标，在诚实文件名里只能体现为“同一身份下的不同文件名”，
不可能是两个标签不同的同名文件——后者只可能是名实不符，需要开包才能识破。

## 必须拿到原文件才敢合并记录的情形

- 确认两份同名记录是否字节相同：文件名给不出哈希，需计算 SHA-256。
- 确认文件名标签是否属实：读取 `.dist-info/WHEEL` 的 `Tag:` 与文件名标签比对。
- 确认 sdist 真实名称/版本：读取包内 `PKG-INFO` 或 `.dist-info/METADATA`。
- 确认归档未损坏、可正常解包。

## 去重决策动作

- `merge-safe`：同名、标签一致且 SHA-256 相同，可合并为一条记录。
- `keep-separate`：哈希不同（同名异字节）或 WHEEL 元数据与文件名矛盾（名实不符）。
- `needs-original-file`：文件名身份一致，但原文件缺失，无法验证字节身份。
- `unparseable`：文件名不符合 PEP 427 / sdist 规范，`packaging` 直接拒绝。

## 最容易只看表面版本号出错的组合

- `acme_router-...` 与 `acme.router-...`：分隔符不同，规范化后是同一项目。
- `2.4.0` 与 `2.4.0.0`：字面不同，PEP 440 规范化后是同一版本（身份键相同）。
- `...-2.4.0-1-...` 与 `...-2.4.0-2-...`：版本号完全相同，差异只在 build 段，
  误当重复合并会丢掉按 PEP 427 应优先的 build 2。
