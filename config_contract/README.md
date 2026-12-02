# config_contract — 发布配置的路径类型合同

配置服务用 PyYAML 的 `yaml.SafeLoader` 安全加载发布配置。本包在不改变
PyYAML 任何默认解析行为的前提下，为一批字段提供**显式的路径类型约定**，
并在违例时给出**精确的错误路径与源码位置**。

## 路径类型约定（默认合同）

| 路径模式 | 期望类型 | 含义 |
| --- | --- | --- |
| `release.date_code` | `str` | 发布记录的日期代码必须是字符串 |
| `deployments[].date_code` | `str` | 每条部署记录（`deployments[0].date_code`、`deployments[1].date_code` …）的同名字段必须是字符串 |
| 其他所有路径 | 不约束 | 沿用 PyYAML SafeLoader 现有规则：裸 `2026-12-03` → `datetime.date`，带时间 → `datetime.datetime`，引号或 `!!str` → `str` |

路径 DSL：`.` 分隔映射键；`[n]` 匹配具体序列下标；`[]` 或 `[*]` 匹配任意
序列下标。合同定义在 `config_contract/contract.py` 的 `DEFAULT_CONTRACTS`，
可通过 `contracts=` 参数传入自定义 `PathTypeContract` 元组。

合法字符串的三种写法都被保留为 `str` 并通过合同：

```yaml
date_code: "2026-12-03"      # 双引号标量，解析器默认标记为 str
date_code: '2026-12-03'      # 单引号同理
date_code: !!str 2026-12-03  # 显式字符串标签
```

裸日期样式 `date_code: 2026-12-03` 会被 SafeLoader 正常解析为
`datetime.date`——它对普通日期字段是正确行为，但在合同路径上构成违例。

## 为什么是路径级校验，而不是改 Loader

YAML 锚点/别名在 PyYAML 组合树里复用同一个 `ScalarNode`，构造后也是同一个
Python 对象（`alias_value is anchored_value`）。因此同一个锚点标量被两个
路径引用、而两个路径合同要求不同类型时，节点级构造钩子无法给同一对象两种
类型。本包的做法是：

1. 用 `ContractSafeLoader(yaml.SafeLoader)`（**每个流一个全新实例、不注册
   任何构造器/解析器**）完成与 `yaml.safe_load` / `yaml.safe_load_all` 完全
   一致的安全组合与构造；
2. 沿节点树按**每次出现的具体路径**遍历，对每个命中合同的路径独立检查
   `isinstance(value, expected)`；
3. 违例记录携带 `document`（多文档下标）、`path`（规范逻辑路径）、
   `expected`、`actual`（实际类型名）、`yaml_tag`（解析标签）、
   `line`/`column`（源码标记）。

于是锚点文档中 `release.date` 按普通日期规则得到 `date`（合规），而
`release.date_code` 引用同一标量却只在该路径上报违例；多文档流中 PyYAML
在每份文档后重置锚点表，逐文档报告互不污染。全程不修改
`yaml.SafeLoader.yaml_implicit_resolvers` / `yaml_constructors` 等全局状态。

## API

```python
import config_contract as cc

# 非抛错检查：返回 ContractReport（含每份文档的 data 与 violations）
report = cc.validate(open("configs/release_stream.yaml", encoding="utf-8").read(),
                     source_name="release_stream.yaml")
for doc in report.documents:
    print(doc.index, doc.ok, [(v.path, v.actual) for v in doc.violations])

# 严格单份入口（语义对齐 yaml.safe_load；多文档流抛 ComposerError）
data = cc.load_file("configs/case_string.yaml")          # 合规 -> dict
try:
    cc.load_file("configs/case_conflict.yaml")           # 冲突 -> ContractTypeError
except cc.ContractTypeError as exc:
    for v in exc.violations:
        print(v.render(include_document=True))            # 错误路径 + 位置

# 严格多文档入口（语义对齐 yaml.safe_load_all；违例跨文档聚合）
docs = cc.load_all_file("configs/release_stream.yaml")

# 一组文件的服务入口
reports = cc.check_paths(["configs/case_string.yaml", "configs/release_stream.yaml"])
```

`ContractTypeError` 是 `yaml.YAMLError` 子类，`.violations` 为结构化违例
列表，`.report` 挂载完整逐文档报告（即使严格入口抛错也能核对实际返回对象）。

## CLI（部署门禁）

```sh
.venv/bin/python -m config_contract check configs/case_string.yaml
.venv/bin/python -m config_contract check configs/case_conflict.yaml --json
.venv/bin/python -m config_contract check configs/*.yaml
```

全部合规退出码 `0`；存在合同违例或 YAML 解析错误退出码 `1`。`--json` 输出
含文档下标与每条违例的路径/类型/标签/行列。

## 场景夹具与核对

`configs/` 下的短配置覆盖题目要求的全部组合：

| 文件 | 场景 | 预期 |
| --- | --- | --- |
| `configs/release_single.yaml` | 单份入口：锚点 `&code_day` 同时用于 `release.date`（普通日期）与 `release.date_code`（字符串合同）；含引号/`!!str` 合法字符串、带时区日期时间、一条裸日期部署记录 | 2 条违例：`release.date_code`、`deployments[1].date_code` |
| `configs/case_string.yaml` | 两个共用 `2026-12-03` 日期样式的短配置之一：`date_code` 显式引号字符串 | 通过，类型均为 `str` |
| `configs/case_conflict.yaml` | 之二：`date_code: !!timestamp 2026-12-03` 显式日期类型与合同冲突 | 仅 1 条违例 `release.date_code`（line 7 col 14），被严格入口拒绝；裸 `yaml.safe_load` 仍得到 `date` |
| `configs/release_stream.yaml` | 多文档入口 4 份文档：文档0 跨路径同锚点不同合同；文档1 全显式字符串合规；文档2 仅显式 `!!timestamp` 冲突；文档3 复用同名锚点但值为 2027-06-01 验证隔离 | 文档结果 `[违例, 合规, 违例, 违例]`，聚合 3 条违例，文档下标 0/2/3 |

运行端到端核对（73 项断言，含实际类型、对象身份、错误路径、合同后普通加载、
全局注册表快照与 CLI 子进程）：

```sh
.venv/bin/python scripts/verify_contract.py
```

运行单元测试（20 项，`unittest`/pytest 均可收集）：

```sh
.venv/bin/python tests/test_path_type_contract.py
# 或：.venv/bin/python -m unittest tests.test_path_type_contract
```
