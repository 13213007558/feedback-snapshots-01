# 资源作用域授权实验（`importlib_resources.as_file`）

对应任务 **FB-20261205-WORK-57244** 的可运行记录：把“已获准的使用权”和
`importlib_resources.as_file` 派生出的**真实路径**一起交给处理器；每个持有者只能在
自己的作用域内使用资源。用一个很小的目录包和它的 zip 副本，记录两条后端上的路径、
实际内容与每次退出后的文件状态，覆盖重叠失败、两种相反离开顺序与嵌套重入。

## 运行

在仓库根目录（本仓库 `.venv` 已以 editable 方式安装 `importlib_resources`）：

```sh
.venv/bin/python resource_scope_lab/run_record.py
```

成功时退出码为 `0`，并生成：

- `records/REPORT.md` —— 中文人读记录：结论、资源内容、逐场景时间线、退出后状态表、全部断言；
- `records/transcript.json` —— 合并后的完整机器记录（每个事件、每次读取的完整内容与哈希、快照、断言）；
- `records/runs/directory.json`、`records/runs/zip.json` —— 两个后端子进程的原始记录。

可选校验：

```sh
.venv/bin/pytest resource_scope_lab/tests -q -p no:cacheprovider
```

只跑单个后端：

```sh
.venv/bin/python resource_scope_lab/run_record.py --backend zip --out records/runs/zip.json
```

## 目录

- `package_src/tiny_pkg/` —— 最小目录包：`__init__.py` 与唯一资源 `asset.txt`（461 字节，固定内容）。
- `artifacts/tiny_pkg.zip` —— 目录包的 zip 副本（由 `scope_lab/backend.py:build_zip` 确定性构建，固定时间戳）。
- `scope_lab/grant.py` —— 核心机制：
  - `ApprovalBoard` / `Grant`：显式获准清单，只为已批准的调用签发一次性使用权凭证；
  - `approved_hold(...)`：**唯一**调用 `importlib_resources.files(...).joinpath(...)` 与
    `as_file(...)` 的地方；授权校验在进入 `as_file` 之前，未获准调用直接抛 `AccessDenied`，
    因此不可能触发临时副本解压；
  - `HeldResource`：处理器收到的唯一对象，同时持有 `grant` 与真实 `path`；作用域退出后
    `closed=True`，再调用 `read_*` / 访问 `path` 抛 `ScopeClosedError`。
- `scope_lab/scenarios.py` —— 三个场景的编排与不变量断言。
- `scope_lab/observe.py` —— 有序事件、路径/文件快照（exists/size/sha256）、私有临时目录条目清单。
- `scope_lab/report.py` —— `REPORT.md` 渲染。
- `run_record.py` —— 构建 zip、以独立子进程分别运行 `directory` / `zip` 后端（保证
  `tiny_pkg` 只从一个来源导入）、合并记录、渲染报告、汇总退出码。
- `tests/test_scope_lab.py` —— 端到端 pytest 校验。

## 覆盖的场景（两个后端各跑一遍）

| 场景 | 编排 | 离开顺序（被断言） |
| --- | --- | --- |
| `overlap-failer-exits-first` | `reader-A`、`reader-B` 重叠读同名资源；A 中途失败 | A(失败) → B(正常) |
| `overlap-survivor-exits-first` | 顺序相反：B 正常处理完先退出，A 仍持文件续读，随后 A 失败 | B(正常) → A(失败) |
| `reentrancy-nested` | 外层处理中沿调用链嵌套打开同一资源的内层作用域；内层失败 | R-inner(失败) → R-outer(正常) |

每个场景的重叠期间都有**未获准的第三项** `reader-C-unapproved` 尝试打开，断言其被
`AccessDenied` 拒绝且私有临时目录条目前后差分是空集。

## 观测到的关键事实

- **目录后端**：`files('tiny_pkg').joinpath('asset.txt')` 就是 `pathlib.Path`，
  `as_file` 的 `pathlib.Path` 分支直接产出包内原路径；6 次获取指向同一文件，
  任何持有者退出后原文件仍在、哈希不变。
- **zip 后端**：Traversable 为 `zipfile._path.Path`，`as_file` 对每次调用各自
  `tempfile.mkstemp(suffix='asset.txt')` 解压出独立副本（落在实验私有的
  `records/tmp/tmp<rand>asset.txt`）；重叠持有者路径互不相同、内容哈希一致；
  一个持有者退出后其副本 `exists=False`，而仍持有同伴的路径快照始终存在且可再次读取；
  全部退出后 `records/tmp/` 为空，`artifacts/tiny_pkg.zip` 与 `package_src/` 原文件均保留。
- **作用域边界**：所有持有者在退出后再次读取都收到 `ScopeClosedError`。
- 最近一次完整运行：**90/90 断言通过**（directory 38、zip 42、跨后端 10），pytest 端到端通过。

本实验只使用 `importlib_resources` 的公开 API（`files` / `as_file`），不修改仓库内
`importlib_resources/` 的任何代码。
