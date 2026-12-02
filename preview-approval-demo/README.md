# 预览成员集与批准绑定（FB-20261203-WORK-57134）

本目录是任务「本地预览先选择要检查的归档成员，安全审批需要核对最终展开的成员集。为现有选择入口增加可选批准，目录被展开以后再交给 WriterFactory，正常地选择单个文件仍可使用」的可运行交付。

实现分两层：

- **库能力（`../py7zr/py7zr.py`、`../py7zr/exceptions.py`、`../py7zr/__init__.py`）**：在现有选择入口 `SevenZipFile.extract(...)` / `extractall(...)` 上新增可选 `approval` 批准门，并新增 `SevenZipFile.expand_targets(...)` 展开阶段。选择目标（含目录）先经真实归档目录展开为具体成员，批准门核对**最终写入集合**后，才在注册/解压阶段把获准成员交给 `WriterFactory`；拒绝发生在任何 writer 创建、输出目录创建和 worker 解压之前。
- **验收场景（`run_scenario.py`）**：用临时归档准备 3 个普通根成员（`README.md`、`overview.txt`、`numbers.csv`）和 1 个显式目录 `docs/`（含 `docs/guide.txt`、`docs/private.txt` 两个成员），用计数型 `RecordingFactory`（继承 `py7zr.io.WriterFactory`）记录实际 `create`/`close` 的 writer，跑通四个用例并把证据落盘到 `evidence/`。

## 要证明的安全性质

- **目录先展开、批准核对最终集合、再交接 WriterFactory**：`targets=["docs"], recursive=True` 经 `expand_targets` 展开为 `["docs", "docs/guide.txt", "docs/private.txt"]`；目录条目本身不产生 writer，批准门收到的最终写入集合是 `["docs/guide.txt", "docs/private.txt"]`。用例 A 记录了批准决策时刻 `factory.create` 计数为 0，证明批准先于任何 writer 开启。
- **批准集与实际选择绑定（部分批准）**：用例 B 中审批人核对完整展开集后只授权 `docs/guide.txt`（目录被批准，但其中 `docs/private.txt` 未获准）。`RecordingFactory` 的计数证明实际开启的 writer 只有 `["docs/guide.txt"]`（数量 1）；`docs/private.txt` 没有工厂产物，且 `archive.worker.target_filepath[private.id] is None`，即该成员不会被交给任何 writer。
- **审批拒绝时的剩余状态（fail-closed）**：用例 C 中批准门对最终集合返回 `False`，`extract` 抛出 `py7zr.ApprovalDenied`，异常携带 `requested_targets / expanded / denied`。此时工厂事件为空、`products` 为空、writer 开启数为 0；请求的磁盘输出目录 `evidence/reject-state/extracted` 未被创建（批准在 `path.mkdir` 之前）；归档 `namelist()` 前后一致。
- **拒绝后单文件操作仍可用**：用例 C 在**同一个 `SevenZipFile` 句柄**上捕获拒绝后，立即以无批准的普通单文件选择 `targets=["README.md"]` + 新工厂预览，成功开启 `README.md` writer 并取回正确内容。用例 D 另做无批准的单文件内存预览（`overview.txt`）与磁盘提取（`numbers.csv`）对照，确认既有单文件路径行为不变。

## 交给验收者的三类结果

- **实际开启过的 writer**：`evidence/preview-results.json` 的 `writers_opened`（含用例、顺序号、成员名、事件）；逐用例工厂事件见 `evidence/cases/A-full-approval.json`、`evidence/cases/B-partial-denial.json`、`evidence/cases/C-rejection-state.json`、`evidence/cases/D-plain-single-file.json`。
- **预览拿到的内容**：`evidence/preview-results.json` 的 `preview_content`（UTF-8 文本、字节数、sha256、writer 关闭状态）；实际字节保存在 `evidence/opened/`（如 `A__docs__guide.txt`、`B__docs__guide.txt`、`C-followup__README.md`、`D__overview.txt`）；磁盘单文件对照在 `evidence/disk-single/numbers.csv`。
- **审批拒绝时剩余的状态**：`evidence/preview-results.json` 的 `approval_rejection_state`（异常类型与集合、拒绝后 writer/产物、输出目录是否存在、目录列举、归档目录前后快照、同句柄单文件复用结果），完整结构在 `evidence/cases/C-rejection-state.json`。

辅助证据：`evidence/scenario-verdict.json`（25 项机器校验全部通过）、`evidence/run-transcript.txt`（完整运行日志）、`evidence/archive-catalog.json`（归档成员目录与内容指纹、容器 sha256）、`evidence/selection-plan.json`（选择→展开计划）、`evidence/archives/preview-members.7z`（本次临时归档的证据副本；原始临时目录在运行日志中记录，位于系统 `TMPDIR`）。

## 结果矩阵（本次运行）

| 用例 | 选择目标 | 批准门决策 | 实际开启的 writer | 预览/落盘内容 | 结论 |
| --- | --- | --- | --- | --- | --- |
| A | `docs`（recursive） | `True`（全部） | `docs/guide.txt`、`docs/private.txt` | 两份目录成员内容指纹一致 | PASS |
| B | `docs`（recursive） | 仅 `["docs/guide.txt"]` | 只有 `docs/guide.txt`（计数 1） | `guide.txt` 正确；`private.txt` 无 writer | PASS |
| C | `docs`（recursive） | `False`（整组拒绝） | 无（0 个） | 抛出 `ApprovalDenied`；无产物、无输出目录、目录不变 | PASS |
| C 续 | 同一句柄 `README.md` | 无批准（普通单文件） | `README.md` | 内容指纹一致 | PASS |
| D | `overview.txt` / `numbers.csv` | 无批准 | `overview.txt`（内存） | 内存内容与磁盘字节均正确 | PASS |

## 复现

在仓库根目录（本目录的上一级）执行：

```sh
# 反馈任务锁定的 Python 3.12 环境（.venv 已以 editable 方式安装本仓库）
.venv/bin/python preview-approval-demo/run_scenario.py

# 或使用任意能导入仓库 py7zr 的 Python 3.10+（脚本会自动把仓库根加入 sys.path）
python3 preview-approval-demo/run_scenario.py
```

驱动每次运行先清空并重建 `evidence/`，再在系统临时目录建归档、运行全部用例、写出 JSON 证据与 `scenario-verdict.json`；任一安全断言失败时以退出码 `1` 结束（成功为 `0`）。成员内容与 sha256 是固定的；归档容器字节哈希与时间戳随打包时刻变化。

库级回归测试（含本特性 12 个用例，覆盖单文件兼容、目录展开、全量/部分/整组批准、拒绝后复用、契约错误、磁盘提取与 `extractall`）：

```sh
.venv/bin/python -m pytest -q -o addopts= --noconftest tests/test_approval.py
```

说明：本环境的 `tests/conftest.py` 依赖未在 `.feedback/requirements.txt` 中锁定的 `pytest-benchmark`，因此反馈基线命令按 `.feedback/README.md` 使用 `--noconftest` 运行 `tests/test_unit.py`；新测试同样不依赖 conftest 夹具。

## 库 API 用法示例

```python
import py7zr
from py7zr import WriterFactory, Py7zIO, ApprovalDenied

class CountingFactory(WriterFactory):
    def __init__(self):
        self.opened = []
        self.products = {}
    def create(self, filename):
        self.opened.append(filename)
        buf = ...  # 返回实现 Py7zIO 的内存对象
        self.products[filename] = buf
        return buf

def reviewer(expanded_names):
    # expanded_names 是目录展开后的最终写入集合（归档顺序）
    if "docs/private.txt" not in approved_scope:
        return ["docs/guide.txt"]   # 只批准子集；返回 False 则整组拒绝
    return True

factory = CountingFactory()
with py7zr.SevenZipFile("preview.7z") as archive:
    plan = archive.expand_targets(targets=["docs"], recursive=True)
    archive.extract(targets=["docs"], recursive=True, approval=reviewer, factory=factory)
for name, io_obj in factory.products.items():
    print(name, io_obj.read())
```

## 设计边界

- 批准门是**可选**参数：不传 `approval` 时，`extract`/`extractall` 的选择、匹配与 WriterFactory 交接路径与旧行为一致，既有单文件调用无需改动。
- 批准契约是 fail-closed 的：门返回 `False` 或空/不相交授权集合时抛 `ApprovalDenied`，且发生在任何副作用之前；门自身抛异常也会中止提取。
- 授权以**归档成员名**（目录展开后的具体成员）为绑定键；工厂收到的输出名在常规安全命名下与成员名一致（`path=None` 时 `get_sanitized_output_path` 返回相对 Posix 路径）。
- 本演示不修改归档、不把被拒成员解压到磁盘；`evidence/disk-single/` 仅包含用例 D 明确授权的单文件对照产物。
