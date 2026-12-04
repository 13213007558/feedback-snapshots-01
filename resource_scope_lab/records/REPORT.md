# 资源作用域授权实验记录（FB-20261205-WORK-57244）

本记录由 `resource_scope_lab/run_record.py` 自动生成，覆盖**目录包**与 **zip 副本**两个后端、
**重叠失败先离开 / 健康方先离开（顺序相反）** 两种离开次序，以及**嵌套重入**场景。
逐事件的完整机器记录（含每次读取的完整内容、绝对路径、文件快照）见 `records/transcript.json`；
每个后端子进程的原始记录见 `records/runs/directory.json` 与 `records/runs/zip.json`。

## 一、总体结论

- 断言合计 **90/90 通过**；总体状态：✅ **全部符合预期**
- **授权与路径绑定**：每次获准调用由 `ApprovalBoard` 签发 `Grant`，`approved_hold` 先校验授权、再进入 `importlib_resources.as_file`，处理器只收到同时携带 `grant` 与真实路径的 `HeldResource`；作用域退出后再读取会抛 `ScopeClosedError`。
- **目录后端（开发机布局）**：`as_file` 走 `pathlib.Path` 退化分支，持有者直接使用包内原文件 `package_src/tiny_pkg/asset.txt`（6 次获取全部指向同一路径），任何退出都不删除原文件。
- **zip 后端（发布布局）**：`as_file` 对 zip 内资源每次调用都解压出独立临时文件（本次 6 次获取得到 6 个互不相同的 `records/tmp/tmp*asset.txt`）；一个持有者退出只清理自己的副本，重叠中的另一持有者路径始终存在且内容可读。
- **失败隔离**：场景一 A 中途失败先退出后，B 仍在自己作用域内再次读到完整正确内容；场景二反向离开顺序中 B 先正常退出，A 仍可读并在随后失败；场景三嵌套重入的内层失败只清理内层副本，外层续读成功。
- **未获准第三项**：`reader-C-unapproved` 在三个场景的重叠期间均被 `AccessDenied` 拒绝于 `as_file` 之前，私有临时目录条目前后差分始终为空——没有创建任何临时副本。
- **收尾**：全部场景与跨后端断言 10/10 项跨后端检查通过；目录包原有文件与 `artifacts/tiny_pkg.zip` 在全部处理结束后仍存在且哈希不变。

## 二、实验对象与实际内容

- 目录包：`resource_scope_lab/package_src/tiny_pkg/`（`__init__.py` + `asset.txt`），资源 `package_src/tiny_pkg/asset.txt` 为 461 字节，sha256=`5ffa006db051ed813f12ea9883d8f69acaf02e337e7ba4e161d16020303d74e6`。
- zip 副本：`resource_scope_lab/artifacts/tiny_pkg.zip`（sha256=`119e30e9e7b0a7eb`，由 `scope_lab/backend.py:build_zip` 确定性构建）。
- 两个后端读取的是**同一份资源内容**，每次 `resource_read` 事件都在 transcript 中记录了完整文本与哈希。

```text
TINY_PKG SHARED ASSET — scope-lab FB-20261205-WORK-57244
resource: tiny_pkg/asset.txt
rule: the usage grant and the real path are handed to one holder together
line-1: directory backend -> as_file yields the original file in place
line-2: zip backend      -> every as_file scope gets its own extracted copy
line-3: one holder exiting must never remove another live holder's file
marker-中文: 同一资源、各自作用域、退出互不影响
end-of-asset
```

zip 成员：

| 成员 | 大小 | sha256(16) |
| --- | --- | --- |
| `tiny_pkg/__init__.py` | 350 | `019782493dd876ed` |
| `tiny_pkg/asset.txt` | 461 | `5ffa006db051ed81` |

## 三、逐场景时间线与退出后文件状态

### 后端 `directory`

- 包来源 `tiny_pkg.__file__`：`package_src/tiny_pkg/__init__.py`
- 运行环境：Python `3.12.11 (main, Sep 18 2025, 19:41:45) [Clang 20.1.4 ]`；`importlib_resources` 来自 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57244/workspace/importlib_resources/__init__.py`
- 断言统计：38/38 通过

#### 场景一 · 重叠读取：失败方 A 先离开，存活方 B 继续读

> 两个获准调用重叠同名资源；reader-A 中途失败并先离开，reader-B 持自己的文件继续读取

- `#5` **grant_issued** `reader-A`：签发使用权 `GRANT-001`（resource=`asset.txt`）
- `#6` **traversable_resolved** `reader-A`：`importlib_resources.files(...).joinpath(...)` 解析为 `pathlib.PosixPath` → `package_src/tiny_pkg/asset.txt`
- `#7` **grant_and_path_handed** `reader-A`：**使用权与实际路径一并交给处理器** `GRANT-001` → `package_src/tiny_pkg/asset.txt`
- `#8` **hold_acquired** `reader-A`：进入作用域并取得文件 `package_src/tiny_pkg/asset.txt`（exists=True, size=461, sha256=`5ffa006db051`）
- `#9` **resource_read** `reader-A`：读取 [A-first-read] → `package_src/tiny_pkg/asset.txt`，461 B，sha256=`5ffa006db051ed81`；实际内容（JSON 转义，全文见 transcript）：`"TINY_PKG SHARED ASSET — scope-lab FB-20261205-WORK-57244\nresource: tiny_pkg/asset.txt\nrule: the usage grant and the real path are handed to one holder together\nline-1: directory backend -> as_file yields the original file in place\nline-2: zip backend      -> every as_file scope gets its own extracted copy\nline-3: one holder exiting must never remove another live holder's file\nmarker-中文: 同一资源、各自作用域、退出互不影响\nend-of-asset\n"`
- `#10` **grant_issued** `reader-B`：签发使用权 `GRANT-002`（resource=`asset.txt`）
- `#11` **traversable_resolved** `reader-B`：`importlib_resources.files(...).joinpath(...)` 解析为 `pathlib.PosixPath` → `package_src/tiny_pkg/asset.txt`
- `#12` **grant_and_path_handed** `reader-B`：**使用权与实际路径一并交给处理器** `GRANT-002` → `package_src/tiny_pkg/asset.txt`
- `#13` **hold_acquired** `reader-B`：进入作用域并取得文件 `package_src/tiny_pkg/asset.txt`（exists=True, size=461, sha256=`5ffa006db051`）
- `#14` **resource_read** `reader-B`：读取 [B-first-read] → `package_src/tiny_pkg/asset.txt`，461 B，sha256=`5ffa006db051ed81`；实际内容（JSON 转义，全文见 transcript）：`"TINY_PKG SHARED ASSET — scope-lab FB-20261205-WORK-57244\nresource: tiny_pkg/asset.txt\nrule: the usage grant and the real path are handed to one holder together\nline-1: directory backend -> as_file yields the original file in place\nline-2: zip backend      -> every as_file scope gets its own extracted copy\nline-3: one holder exiting must never remove another live holder's file\nmarker-中文: 同一资源、各自作用域、退出互不影响\nend-of-asset\n"`
- `#15` **overlap_checkpoint**：重叠检查点 [A-and-B-overlapping]：reader-A→`package_src/tiny_pkg/asset.txt`(exists=True,sha=`5ffa006db051`); reader-B→`package_src/tiny_pkg/asset.txt`(exists=True,sha=`5ffa006db051`)
- `#16` **denied_attempt_start** `reader-C-unapproved`：第三项 `reader-C-unapproved` 发起打开尝试；尝试前临时目录条目 0 个
- `#17` **access_denied** `reader-C-unapproved`：**未获准，拒绝打开**（AccessDenied: call 'reader-C-unapproved' is not approved for resource 'asset.txt'）；进入作用域=False；临时条目 before=[] after=[]；新增临时副本=[]
- `#18` **processor_failure_point** `reader-A`：处理器在中途抛出失败：reader-A injected failure while processing mid-way；对端状态：`reader-B`
- `#19` **processor_raised** `reader-A`：异常穿过 `as_file` 作用域：`ProcessingFailure: reader-A injected failure while processing mid-way`
- `#20` **scope_closed** `reader-A`：处理器侧句柄关闭（本持有者累计读取 1 次）
- `#21` **holder_exited** `reader-A`：**持有者退出后的文件状态** `reader-A` → `package_src/tiny_pkg/asset.txt`：exists=True, is_file=True, size=461, sha256=`5ffa006db051`；私有临时目录现存条目=[]
- `#22` **overlap_checkpoint**：重叠检查点 [after-A-exit-B-still-held]：reader-B→`package_src/tiny_pkg/asset.txt`(exists=True,sha=`5ffa006db051`)
- `#23` **resource_read** `reader-B`：读取 [B-read-after-A-failure] → `package_src/tiny_pkg/asset.txt`，461 B，sha256=`5ffa006db051ed81`；实际内容（JSON 转义，全文见 transcript）：`"TINY_PKG SHARED ASSET — scope-lab FB-20261205-WORK-57244\nresource: tiny_pkg/asset.txt\nrule: the usage grant and the real path are handed to one holder together\nline-1: directory backend -> as_file yields the original file in place\nline-2: zip backend      -> every as_file scope gets its own extracted copy\nline-3: one holder exiting must never remove another live holder's file\nmarker-中文: 同一资源、各自作用域、退出互不影响\nend-of-asset\n"`
- `#24` **scope_closed** `reader-B`：处理器侧句柄关闭（本持有者累计读取 2 次）
- `#25` **holder_exited** `reader-B`：**持有者退出后的文件状态** `reader-B` → `package_src/tiny_pkg/asset.txt`：exists=True, is_file=True, size=461, sha256=`5ffa006db051`；私有临时目录现存条目=[]
- `#26` **post_exit_use_attempt** `reader-A`：退出后再次使用 `reader-A` → 被作用域拦截=True（holder reader-A scope has exited; the resource can only be used inside its own scope）
- `#27` **post_exit_use_attempt** `reader-B`：退出后再次使用 `reader-B` → 被作用域拦截=True（holder reader-B scope has exited; the resource can only be used inside its own scope）
- `#28` **scenario_end**：场景结束，实际离开顺序 `['reader-A', 'reader-B']`

| 离开序 | 持有者 | 记录路径（相对 lab） | 退出后 exists | size | sha256(12) |
| --- | --- | --- | --- | --- | --- |
| 1 | `reader-A` | `package_src/tiny_pkg/asset.txt` | True | 461 | `5ffa006db051` |
| 2 | `reader-B` | `package_src/tiny_pkg/asset.txt` | True | 461 | `5ffa006db051` |

| 断言 | 结果 | 证据 |
| --- | --- | --- |
| `content.overlap-failer-exits-first.reader-A.A-first-read` | ✅ PASS | reader-A [A-first-read] read 461 bytes sha256=5ffa006db051ed81 matches approved asset |
| `content.overlap-failer-exits-first.reader-B.B-first-read` | ✅ PASS | reader-B [B-first-read] read 461 bytes sha256=5ffa006db051ed81 matches approved asset |
| `paths.overlap-failer-exits-first.directory-shared-original` | ✅ PASS | both holders use the in-place package file: package_src/tiny_pkg/asset.txt |
| `unapproved.overlap-failer-exits-first.creates-no-temp-copy` | ✅ PASS | denial=AccessDenied; new temp entries around attempt=[] |
| `exit-cleanup.overlap-failer-exits-first.reader-A.failer-first` | ✅ PASS | directory backend never copies: original package_src/tiny_pkg/asset.txt still present after exit |
| `peer-survives.overlap-failer-exits-first.reader-B.after-reader-A-exit` | ✅ PASS | peer file package_src/tiny_pkg/asset.txt still present while holder active (state={'path': '/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57244/workspace/resource_scope_lab/package_src/tiny_pkg/asset.txt', 'exists': True, 'is_file': True, 'size': 461, 'sha256': '5ffa006db051ed813f12ea9883d8f69acaf02e337e7ba4e161d16020303d74e6'}) |
| `content.overlap-failer-exits-first.reader-B.B-read-after-A-failure` | ✅ PASS | reader-B [B-read-after-A-failure] read 461 bytes sha256=5ffa006db051ed81 matches approved asset |
| `survivor.overlap-failer-exits-first.B-continues-reading` | ✅ PASS | reader-B reads the full approved content again while still inside its own scope |
| `exit-cleanup.overlap-failer-exits-first.reader-B.survivor-last` | ✅ PASS | directory backend never copies: original package_src/tiny_pkg/asset.txt still present after exit |
| `scope-closed.overlap-failer-exits-first.reader-A` | ✅ PASS | read after scope exit raises ScopeClosedError |
| `scope-closed.overlap-failer-exits-first.reader-B` | ✅ PASS | read after scope exit raises ScopeClosedError |
| `exit-order.overlap-failer-exits-first` | ✅ PASS | observed departure order: ['reader-A', 'reader-B'] |

#### 场景二 · 顺序相反：健康方 B 先离开，A 持文件续读之后失败

> 顺序相反的离开：reader-B 正常处理完先退出，reader-A 仍持有并再次读取，随后 A 中途失败最后离开

- `#30` **grant_issued** `reader-A`：签发使用权 `GRANT-001`（resource=`asset.txt`）
- `#31` **traversable_resolved** `reader-A`：`importlib_resources.files(...).joinpath(...)` 解析为 `pathlib.PosixPath` → `package_src/tiny_pkg/asset.txt`
- `#32` **grant_and_path_handed** `reader-A`：**使用权与实际路径一并交给处理器** `GRANT-001` → `package_src/tiny_pkg/asset.txt`
- `#33` **hold_acquired** `reader-A`：进入作用域并取得文件 `package_src/tiny_pkg/asset.txt`（exists=True, size=461, sha256=`5ffa006db051`）
- `#34` **resource_read** `reader-A`：读取 [A-first-read] → `package_src/tiny_pkg/asset.txt`，461 B，sha256=`5ffa006db051ed81`；实际内容（JSON 转义，全文见 transcript）：`"TINY_PKG SHARED ASSET — scope-lab FB-20261205-WORK-57244\nresource: tiny_pkg/asset.txt\nrule: the usage grant and the real path are handed to one holder together\nline-1: directory backend -> as_file yields the original file in place\nline-2: zip backend      -> every as_file scope gets its own extracted copy\nline-3: one holder exiting must never remove another live holder's file\nmarker-中文: 同一资源、各自作用域、退出互不影响\nend-of-asset\n"`
- `#35` **grant_issued** `reader-B`：签发使用权 `GRANT-002`（resource=`asset.txt`）
- `#36` **traversable_resolved** `reader-B`：`importlib_resources.files(...).joinpath(...)` 解析为 `pathlib.PosixPath` → `package_src/tiny_pkg/asset.txt`
- `#37` **grant_and_path_handed** `reader-B`：**使用权与实际路径一并交给处理器** `GRANT-002` → `package_src/tiny_pkg/asset.txt`
- `#38` **hold_acquired** `reader-B`：进入作用域并取得文件 `package_src/tiny_pkg/asset.txt`（exists=True, size=461, sha256=`5ffa006db051`）
- `#39` **resource_read** `reader-B`：读取 [B-first-read] → `package_src/tiny_pkg/asset.txt`，461 B，sha256=`5ffa006db051ed81`；实际内容（JSON 转义，全文见 transcript）：`"TINY_PKG SHARED ASSET — scope-lab FB-20261205-WORK-57244\nresource: tiny_pkg/asset.txt\nrule: the usage grant and the real path are handed to one holder together\nline-1: directory backend -> as_file yields the original file in place\nline-2: zip backend      -> every as_file scope gets its own extracted copy\nline-3: one holder exiting must never remove another live holder's file\nmarker-中文: 同一资源、各自作用域、退出互不影响\nend-of-asset\n"`
- `#40` **overlap_checkpoint**：重叠检查点 [A-and-B-overlapping]：reader-A→`package_src/tiny_pkg/asset.txt`(exists=True,sha=`5ffa006db051`); reader-B→`package_src/tiny_pkg/asset.txt`(exists=True,sha=`5ffa006db051`)
- `#41` **denied_attempt_start** `reader-C-unapproved`：第三项 `reader-C-unapproved` 发起打开尝试；尝试前临时目录条目 0 个
- `#42` **access_denied** `reader-C-unapproved`：**未获准，拒绝打开**（AccessDenied: call 'reader-C-unapproved' is not approved for resource 'asset.txt'）；进入作用域=False；临时条目 before=[] after=[]；新增临时副本=[]
- `#43` **processor_completed** `reader-B`：reader-B finishes its processing step and leaves normally first
- `#44` **scope_closed** `reader-B`：处理器侧句柄关闭（本持有者累计读取 1 次）
- `#45` **holder_exited** `reader-B`：**持有者退出后的文件状态** `reader-B` → `package_src/tiny_pkg/asset.txt`：exists=True, is_file=True, size=461, sha256=`5ffa006db051`；私有临时目录现存条目=[]
- `#46` **overlap_checkpoint**：重叠检查点 [after-B-exit-A-still-held]：reader-A→`package_src/tiny_pkg/asset.txt`(exists=True,sha=`5ffa006db051`)
- `#47` **resource_read** `reader-A`：读取 [A-read-after-B-exit] → `package_src/tiny_pkg/asset.txt`，461 B，sha256=`5ffa006db051ed81`；实际内容（JSON 转义，全文见 transcript）：`"TINY_PKG SHARED ASSET — scope-lab FB-20261205-WORK-57244\nresource: tiny_pkg/asset.txt\nrule: the usage grant and the real path are handed to one holder together\nline-1: directory backend -> as_file yields the original file in place\nline-2: zip backend      -> every as_file scope gets its own extracted copy\nline-3: one holder exiting must never remove another live holder's file\nmarker-中文: 同一资源、各自作用域、退出互不影响\nend-of-asset\n"`
- `#48` **processor_failure_point** `reader-A`：处理器在中途抛出失败：reader-A injected failure after peer departure；对端状态：`reader-B`
- `#49` **processor_raised** `reader-A`：异常穿过 `as_file` 作用域：`ProcessingFailure: reader-A injected failure after peer departure`
- `#50` **scope_closed** `reader-A`：处理器侧句柄关闭（本持有者累计读取 2 次）
- `#51` **holder_exited** `reader-A`：**持有者退出后的文件状态** `reader-A` → `package_src/tiny_pkg/asset.txt`：exists=True, is_file=True, size=461, sha256=`5ffa006db051`；私有临时目录现存条目=[]
- `#52` **post_exit_use_attempt** `reader-A`：退出后再次使用 `reader-A` → 被作用域拦截=True（holder reader-A scope has exited; the resource can only be used inside its own scope）
- `#53` **post_exit_use_attempt** `reader-B`：退出后再次使用 `reader-B` → 被作用域拦截=True（holder reader-B scope has exited; the resource can only be used inside its own scope）
- `#54` **scenario_end**：场景结束，实际离开顺序 `['reader-B', 'reader-A']`

| 离开序 | 持有者 | 记录路径（相对 lab） | 退出后 exists | size | sha256(12) |
| --- | --- | --- | --- | --- | --- |
| 1 | `reader-B` | `package_src/tiny_pkg/asset.txt` | True | 461 | `5ffa006db051` |
| 2 | `reader-A` | `package_src/tiny_pkg/asset.txt` | True | 461 | `5ffa006db051` |

| 断言 | 结果 | 证据 |
| --- | --- | --- |
| `content.overlap-survivor-exits-first.reader-A.A-first-read` | ✅ PASS | reader-A [A-first-read] read 461 bytes sha256=5ffa006db051ed81 matches approved asset |
| `content.overlap-survivor-exits-first.reader-B.B-first-read` | ✅ PASS | reader-B [B-first-read] read 461 bytes sha256=5ffa006db051ed81 matches approved asset |
| `paths.overlap-survivor-exits-first.directory-shared-original` | ✅ PASS | both holders use the in-place package file: package_src/tiny_pkg/asset.txt |
| `unapproved.overlap-survivor-exits-first.creates-no-temp-copy` | ✅ PASS | denial=AccessDenied; new temp entries around attempt=[] |
| `exit-cleanup.overlap-survivor-exits-first.reader-B.survivor-first` | ✅ PASS | directory backend never copies: original package_src/tiny_pkg/asset.txt still present after exit |
| `peer-survives.overlap-survivor-exits-first.reader-A.after-reader-B-exit` | ✅ PASS | peer file package_src/tiny_pkg/asset.txt still present while holder active (state={'path': '/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57244/workspace/resource_scope_lab/package_src/tiny_pkg/asset.txt', 'exists': True, 'is_file': True, 'size': 461, 'sha256': '5ffa006db051ed813f12ea9883d8f69acaf02e337e7ba4e161d16020303d74e6'}) |
| `content.overlap-survivor-exits-first.reader-A.A-read-after-B-exit` | ✅ PASS | reader-A [A-read-after-B-exit] read 461 bytes sha256=5ffa006db051ed81 matches approved asset |
| `survivor.overlap-survivor-exits-first.A-continues-reading-before-its-own-failure` | ✅ PASS | reader-A still reads correctly after reader-B's scope exited first |
| `exit-cleanup.overlap-survivor-exits-first.reader-A.failer-last` | ✅ PASS | directory backend never copies: original package_src/tiny_pkg/asset.txt still present after exit |
| `scope-closed.overlap-survivor-exits-first.reader-A` | ✅ PASS | read after scope exit raises ScopeClosedError |
| `scope-closed.overlap-survivor-exits-first.reader-B` | ✅ PASS | read after scope exit raises ScopeClosedError |
| `exit-order.overlap-survivor-exits-first` | ✅ PASS | observed departure order: ['reader-B', 'reader-A'] (reverse of 'overlap-failer-exits-first') |

#### 场景三 · 重入：外层作用域内嵌套打开同名资源，内层失败不外溢

> 重入：外层 reader-R-outer 处理中沿调用链再次获准打开同名资源的内层作用域 reader-R-inner；内层中途失败，外层继续

- `#56` **grant_issued** `reader-R-outer`：签发使用权 `GRANT-001`（resource=`asset.txt`）
- `#57` **traversable_resolved** `reader-R-outer`：`importlib_resources.files(...).joinpath(...)` 解析为 `pathlib.PosixPath` → `package_src/tiny_pkg/asset.txt`
- `#58` **grant_and_path_handed** `reader-R-outer`：**使用权与实际路径一并交给处理器** `GRANT-001` → `package_src/tiny_pkg/asset.txt`
- `#59` **hold_acquired** `reader-R-outer`：进入作用域并取得文件 `package_src/tiny_pkg/asset.txt`（exists=True, size=461, sha256=`5ffa006db051`）
- `#60` **resource_read** `reader-R-outer`：读取 [outer-read-before-reentry] → `package_src/tiny_pkg/asset.txt`，461 B，sha256=`5ffa006db051ed81`；实际内容（JSON 转义，全文见 transcript）：`"TINY_PKG SHARED ASSET — scope-lab FB-20261205-WORK-57244\nresource: tiny_pkg/asset.txt\nrule: the usage grant and the real path are handed to one holder together\nline-1: directory backend -> as_file yields the original file in place\nline-2: zip backend      -> every as_file scope gets its own extracted copy\nline-3: one holder exiting must never remove another live holder's file\nmarker-中文: 同一资源、各自作用域、退出互不影响\nend-of-asset\n"`
- `#61` **reentry_call** `reader-R-outer`：重入调用链 `reader-R-outer` → `reader-R-inner`：outer processor re-enters the approved resource path and opens a nested grant+hold
- `#62` **grant_issued** `reader-R-inner`：签发使用权 `GRANT-002`（resource=`asset.txt`）
- `#63` **traversable_resolved** `reader-R-inner`：`importlib_resources.files(...).joinpath(...)` 解析为 `pathlib.PosixPath` → `package_src/tiny_pkg/asset.txt`
- `#64` **grant_and_path_handed** `reader-R-inner`：**使用权与实际路径一并交给处理器** `GRANT-002` → `package_src/tiny_pkg/asset.txt`
- `#65` **hold_acquired** `reader-R-inner`：进入作用域并取得文件 `package_src/tiny_pkg/asset.txt`（exists=True, size=461, sha256=`5ffa006db051`）
- `#66` **resource_read** `reader-R-inner`：读取 [inner-reentrant-read] → `package_src/tiny_pkg/asset.txt`，461 B，sha256=`5ffa006db051ed81`；实际内容（JSON 转义，全文见 transcript）：`"TINY_PKG SHARED ASSET — scope-lab FB-20261205-WORK-57244\nresource: tiny_pkg/asset.txt\nrule: the usage grant and the real path are handed to one holder together\nline-1: directory backend -> as_file yields the original file in place\nline-2: zip backend      -> every as_file scope gets its own extracted copy\nline-3: one holder exiting must never remove another live holder's file\nmarker-中文: 同一资源、各自作用域、退出互不影响\nend-of-asset\n"`
- `#67` **overlap_checkpoint**：重叠检查点 [outer-and-nested-inner-overlap]：reader-R-outer→`package_src/tiny_pkg/asset.txt`(exists=True,sha=`5ffa006db051`); reader-R-inner→`package_src/tiny_pkg/asset.txt`(exists=True,sha=`5ffa006db051`)
- `#68` **denied_attempt_start** `reader-C-unapproved`：第三项 `reader-C-unapproved` 发起打开尝试；尝试前临时目录条目 0 个
- `#69` **access_denied** `reader-C-unapproved`：**未获准，拒绝打开**（AccessDenied: call 'reader-C-unapproved' is not approved for resource 'asset.txt'）；进入作用域=False；临时条目 before=[] after=[]；新增临时副本=[]
- `#70` **processor_failure_point** `reader-R-inner`：处理器在中途抛出失败：re-entrant reader-R-inner failed mid-processing；对端状态：`reader-R-outer`
- `#71` **processor_raised** `reader-R-inner`：异常穿过 `as_file` 作用域：`ProcessingFailure: re-entrant reader-R-inner failed mid-processing`
- `#72` **scope_closed** `reader-R-inner`：处理器侧句柄关闭（本持有者累计读取 1 次）
- `#73` **holder_exited** `reader-R-inner`：**持有者退出后的文件状态** `reader-R-inner` → `package_src/tiny_pkg/asset.txt`：exists=True, is_file=True, size=461, sha256=`5ffa006db051`；私有临时目录现存条目=[]
- `#74` **overlap_checkpoint**：重叠检查点 [after-inner-exit-outer-still-held]：reader-R-outer→`package_src/tiny_pkg/asset.txt`(exists=True,sha=`5ffa006db051`)
- `#75` **resource_read** `reader-R-outer`：读取 [outer-read-after-inner-failure] → `package_src/tiny_pkg/asset.txt`，461 B，sha256=`5ffa006db051ed81`；实际内容（JSON 转义，全文见 transcript）：`"TINY_PKG SHARED ASSET — scope-lab FB-20261205-WORK-57244\nresource: tiny_pkg/asset.txt\nrule: the usage grant and the real path are handed to one holder together\nline-1: directory backend -> as_file yields the original file in place\nline-2: zip backend      -> every as_file scope gets its own extracted copy\nline-3: one holder exiting must never remove another live holder's file\nmarker-中文: 同一资源、各自作用域、退出互不影响\nend-of-asset\n"`
- `#76` **scope_closed** `reader-R-outer`：处理器侧句柄关闭（本持有者累计读取 2 次）
- `#77` **holder_exited** `reader-R-outer`：**持有者退出后的文件状态** `reader-R-outer` → `package_src/tiny_pkg/asset.txt`：exists=True, is_file=True, size=461, sha256=`5ffa006db051`；私有临时目录现存条目=[]
- `#78` **post_exit_use_attempt** `reader-R-outer`：退出后再次使用 `reader-R-outer` → 被作用域拦截=True（holder reader-R-outer scope has exited; the resource can only be used inside its own scope）
- `#79` **post_exit_use_attempt** `reader-R-inner`：退出后再次使用 `reader-R-inner` → 被作用域拦截=True（holder reader-R-inner scope has exited; the resource can only be used inside its own scope）
- `#80` **scenario_end**：场景结束，实际离开顺序 `['reader-R-inner', 'reader-R-outer']`

| 离开序 | 持有者 | 记录路径（相对 lab） | 退出后 exists | size | sha256(12) |
| --- | --- | --- | --- | --- | --- |
| 1 | `reader-R-inner` | `package_src/tiny_pkg/asset.txt` | True | 461 | `5ffa006db051` |
| 2 | `reader-R-outer` | `package_src/tiny_pkg/asset.txt` | True | 461 | `5ffa006db051` |

| 断言 | 结果 | 证据 |
| --- | --- | --- |
| `content.reentrancy-nested.reader-R-outer.outer-read-before-reentry` | ✅ PASS | reader-R-outer [outer-read-before-reentry] read 461 bytes sha256=5ffa006db051ed81 matches approved asset |
| `content.reentrancy-nested.reader-R-inner.inner-reentrant-read` | ✅ PASS | reader-R-inner [inner-reentrant-read] read 461 bytes sha256=5ffa006db051ed81 matches approved asset |
| `paths.reentrancy-nested.directory-shared-original` | ✅ PASS | both holders use the in-place package file: package_src/tiny_pkg/asset.txt |
| `unapproved.reentrancy-nested.creates-no-temp-copy` | ✅ PASS | denial=AccessDenied; new temp entries around attempt=[] |
| `exit-cleanup.reentrancy-nested.reader-R-inner.nested-inner-fails` | ✅ PASS | directory backend never copies: original package_src/tiny_pkg/asset.txt still present after exit |
| `peer-survives.reentrancy-nested.reader-R-outer.after-reader-R-inner-exit` | ✅ PASS | peer file package_src/tiny_pkg/asset.txt still present while holder active (state={'path': '/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57244/workspace/resource_scope_lab/package_src/tiny_pkg/asset.txt', 'exists': True, 'is_file': True, 'size': 461, 'sha256': '5ffa006db051ed813f12ea9883d8f69acaf02e337e7ba4e161d16020303d74e6'}) |
| `content.reentrancy-nested.reader-R-outer.outer-read-after-inner-failure` | ✅ PASS | reader-R-outer [outer-read-after-inner-failure] read 461 bytes sha256=5ffa006db051ed81 matches approved asset |
| `reentry.reentrancy-nested.outer-survives-nested-failure` | ✅ PASS | outer holder still reads the asset after the nested re-entrant scope failed and exited |
| `exit-cleanup.reentrancy-nested.reader-R-outer.outer-last` | ✅ PASS | directory backend never copies: original package_src/tiny_pkg/asset.txt still present after exit |
| `scope-closed.reentrancy-nested.reader-R-outer` | ✅ PASS | read after scope exit raises ScopeClosedError |
| `scope-closed.reentrancy-nested.reader-R-inner` | ✅ PASS | read after scope exit raises ScopeClosedError |
| `exit-order.reentrancy-nested` | ✅ PASS | nested LIFO departure order: ['reader-R-inner', 'reader-R-outer'] |

### 后端 `zip`

- 包来源 `tiny_pkg.__file__`：`artifacts/tiny_pkg.zip/tiny_pkg/__init__.py`
- 运行环境：Python `3.12.11 (main, Sep 18 2025, 19:41:45) [Clang 20.1.4 ]`；`importlib_resources` 来自 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57244/workspace/importlib_resources/__init__.py`
- 断言统计：42/42 通过

#### 场景一 · 重叠读取：失败方 A 先离开，存活方 B 继续读

> 两个获准调用重叠同名资源；reader-A 中途失败并先离开，reader-B 持自己的文件继续读取

- `#6` **grant_issued** `reader-A`：签发使用权 `GRANT-001`（resource=`asset.txt`）
- `#7` **traversable_resolved** `reader-A`：`importlib_resources.files(...).joinpath(...)` 解析为 `zipfile._path.Path` → `artifacts/tiny_pkg.zip/tiny_pkg/asset.txt`
- `#8` **grant_and_path_handed** `reader-A`：**使用权与实际路径一并交给处理器** `GRANT-001` → `records/tmp/tmp7yzhfhcyasset.txt`
- `#9` **hold_acquired** `reader-A`：进入作用域并取得文件 `records/tmp/tmp7yzhfhcyasset.txt`（exists=True, size=461, sha256=`5ffa006db051`）
- `#10` **resource_read** `reader-A`：读取 [A-first-read] → `records/tmp/tmp7yzhfhcyasset.txt`，461 B，sha256=`5ffa006db051ed81`；实际内容（JSON 转义，全文见 transcript）：`"TINY_PKG SHARED ASSET — scope-lab FB-20261205-WORK-57244\nresource: tiny_pkg/asset.txt\nrule: the usage grant and the real path are handed to one holder together\nline-1: directory backend -> as_file yields the original file in place\nline-2: zip backend      -> every as_file scope gets its own extracted copy\nline-3: one holder exiting must never remove another live holder's file\nmarker-中文: 同一资源、各自作用域、退出互不影响\nend-of-asset\n"`
- `#11` **grant_issued** `reader-B`：签发使用权 `GRANT-002`（resource=`asset.txt`）
- `#12` **traversable_resolved** `reader-B`：`importlib_resources.files(...).joinpath(...)` 解析为 `zipfile._path.Path` → `artifacts/tiny_pkg.zip/tiny_pkg/asset.txt`
- `#13` **grant_and_path_handed** `reader-B`：**使用权与实际路径一并交给处理器** `GRANT-002` → `records/tmp/tmp87hcpy40asset.txt`
- `#14` **hold_acquired** `reader-B`：进入作用域并取得文件 `records/tmp/tmp87hcpy40asset.txt`（exists=True, size=461, sha256=`5ffa006db051`）
- `#15` **resource_read** `reader-B`：读取 [B-first-read] → `records/tmp/tmp87hcpy40asset.txt`，461 B，sha256=`5ffa006db051ed81`；实际内容（JSON 转义，全文见 transcript）：`"TINY_PKG SHARED ASSET — scope-lab FB-20261205-WORK-57244\nresource: tiny_pkg/asset.txt\nrule: the usage grant and the real path are handed to one holder together\nline-1: directory backend -> as_file yields the original file in place\nline-2: zip backend      -> every as_file scope gets its own extracted copy\nline-3: one holder exiting must never remove another live holder's file\nmarker-中文: 同一资源、各自作用域、退出互不影响\nend-of-asset\n"`
- `#16` **overlap_checkpoint**：重叠检查点 [A-and-B-overlapping]：reader-A→`records/tmp/tmp7yzhfhcyasset.txt`(exists=True,sha=`5ffa006db051`); reader-B→`records/tmp/tmp87hcpy40asset.txt`(exists=True,sha=`5ffa006db051`)
- `#17` **denied_attempt_start** `reader-C-unapproved`：第三项 `reader-C-unapproved` 发起打开尝试；尝试前临时目录条目 2 个
- `#18` **access_denied** `reader-C-unapproved`：**未获准，拒绝打开**（AccessDenied: call 'reader-C-unapproved' is not approved for resource 'asset.txt'）；进入作用域=False；临时条目 before=['tmp7yzhfhcyasset.txt', 'tmp87hcpy40asset.txt'] after=['tmp7yzhfhcyasset.txt', 'tmp87hcpy40asset.txt']；新增临时副本=[]
- `#19` **processor_failure_point** `reader-A`：处理器在中途抛出失败：reader-A injected failure while processing mid-way；对端状态：`reader-B`
- `#20` **processor_raised** `reader-A`：异常穿过 `as_file` 作用域：`ProcessingFailure: reader-A injected failure while processing mid-way`
- `#21` **scope_closed** `reader-A`：处理器侧句柄关闭（本持有者累计读取 1 次）
- `#22` **holder_exited** `reader-A`：**持有者退出后的文件状态** `reader-A` → `records/tmp/tmp7yzhfhcyasset.txt`：exists=False, is_file=False, size=None, sha256=`-`；私有临时目录现存条目=['tmp87hcpy40asset.txt']
- `#23` **overlap_checkpoint**：重叠检查点 [after-A-exit-B-still-held]：reader-B→`records/tmp/tmp87hcpy40asset.txt`(exists=True,sha=`5ffa006db051`)
- `#24` **resource_read** `reader-B`：读取 [B-read-after-A-failure] → `records/tmp/tmp87hcpy40asset.txt`，461 B，sha256=`5ffa006db051ed81`；实际内容（JSON 转义，全文见 transcript）：`"TINY_PKG SHARED ASSET — scope-lab FB-20261205-WORK-57244\nresource: tiny_pkg/asset.txt\nrule: the usage grant and the real path are handed to one holder together\nline-1: directory backend -> as_file yields the original file in place\nline-2: zip backend      -> every as_file scope gets its own extracted copy\nline-3: one holder exiting must never remove another live holder's file\nmarker-中文: 同一资源、各自作用域、退出互不影响\nend-of-asset\n"`
- `#25` **scope_closed** `reader-B`：处理器侧句柄关闭（本持有者累计读取 2 次）
- `#26` **holder_exited** `reader-B`：**持有者退出后的文件状态** `reader-B` → `records/tmp/tmp87hcpy40asset.txt`：exists=False, is_file=False, size=None, sha256=`-`；私有临时目录现存条目=[]
- `#27` **post_exit_use_attempt** `reader-A`：退出后再次使用 `reader-A` → 被作用域拦截=True（holder reader-A scope has exited; the resource can only be used inside its own scope）
- `#28` **post_exit_use_attempt** `reader-B`：退出后再次使用 `reader-B` → 被作用域拦截=True（holder reader-B scope has exited; the resource can only be used inside its own scope）
- `#29` **scenario_end**：场景结束，实际离开顺序 `['reader-A', 'reader-B']`

| 离开序 | 持有者 | 记录路径（相对 lab） | 退出后 exists | size | sha256(12) |
| --- | --- | --- | --- | --- | --- |
| 1 | `reader-A` | `records/tmp/tmp7yzhfhcyasset.txt` | False | - | `-` |
| 2 | `reader-B` | `records/tmp/tmp87hcpy40asset.txt` | False | - | `-` |

| 断言 | 结果 | 证据 |
| --- | --- | --- |
| `content.overlap-failer-exits-first.reader-A.A-first-read` | ✅ PASS | reader-A [A-first-read] read 461 bytes sha256=5ffa006db051ed81 matches approved asset |
| `content.overlap-failer-exits-first.reader-B.B-first-read` | ✅ PASS | reader-B [B-first-read] read 461 bytes sha256=5ffa006db051ed81 matches approved asset |
| `paths.overlap-failer-exits-first.zip-distinct-private-copies` | ✅ PASS | zip holders got independent extracted files in records/tmp: records/tmp/tmp7yzhfhcyasset.txt != records/tmp/tmp87hcpy40asset.txt |
| `content.overlap-failer-exits-first.zip-copies-match-asset` | ✅ PASS | both extracted copies have the same sha256 as the directory package asset |
| `unapproved.overlap-failer-exits-first.creates-no-temp-copy` | ✅ PASS | denial=AccessDenied; new temp entries around attempt=[] |
| `exit-cleanup.overlap-failer-exits-first.reader-A.failer-first` | ✅ PASS | zip temp copy records/tmp/tmp7yzhfhcyasset.txt removed after exit (state={'path': '/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57244/workspace/resource_scope_lab/records/tmp/tmp7yzhfhcyasset.txt', 'exists': False, 'is_file': False}) |
| `peer-survives.overlap-failer-exits-first.reader-B.after-reader-A-exit` | ✅ PASS | peer file records/tmp/tmp87hcpy40asset.txt still present while holder active (state={'path': '/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57244/workspace/resource_scope_lab/records/tmp/tmp87hcpy40asset.txt', 'exists': True, 'is_file': True, 'size': 461, 'sha256': '5ffa006db051ed813f12ea9883d8f69acaf02e337e7ba4e161d16020303d74e6'}) |
| `content.overlap-failer-exits-first.reader-B.B-read-after-A-failure` | ✅ PASS | reader-B [B-read-after-A-failure] read 461 bytes sha256=5ffa006db051ed81 matches approved asset |
| `survivor.overlap-failer-exits-first.B-continues-reading` | ✅ PASS | reader-B reads the full approved content again while still inside its own scope |
| `exit-cleanup.overlap-failer-exits-first.reader-B.survivor-last` | ✅ PASS | zip temp copy records/tmp/tmp87hcpy40asset.txt removed after exit (state={'path': '/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57244/workspace/resource_scope_lab/records/tmp/tmp87hcpy40asset.txt', 'exists': False, 'is_file': False}) |
| `scope-closed.overlap-failer-exits-first.reader-A` | ✅ PASS | read after scope exit raises ScopeClosedError |
| `scope-closed.overlap-failer-exits-first.reader-B` | ✅ PASS | read after scope exit raises ScopeClosedError |
| `exit-order.overlap-failer-exits-first` | ✅ PASS | observed departure order: ['reader-A', 'reader-B'] |

#### 场景二 · 顺序相反：健康方 B 先离开，A 持文件续读之后失败

> 顺序相反的离开：reader-B 正常处理完先退出，reader-A 仍持有并再次读取，随后 A 中途失败最后离开

- `#31` **grant_issued** `reader-A`：签发使用权 `GRANT-001`（resource=`asset.txt`）
- `#32` **traversable_resolved** `reader-A`：`importlib_resources.files(...).joinpath(...)` 解析为 `zipfile._path.Path` → `artifacts/tiny_pkg.zip/tiny_pkg/asset.txt`
- `#33` **grant_and_path_handed** `reader-A`：**使用权与实际路径一并交给处理器** `GRANT-001` → `records/tmp/tmphkyni3egasset.txt`
- `#34` **hold_acquired** `reader-A`：进入作用域并取得文件 `records/tmp/tmphkyni3egasset.txt`（exists=True, size=461, sha256=`5ffa006db051`）
- `#35` **resource_read** `reader-A`：读取 [A-first-read] → `records/tmp/tmphkyni3egasset.txt`，461 B，sha256=`5ffa006db051ed81`；实际内容（JSON 转义，全文见 transcript）：`"TINY_PKG SHARED ASSET — scope-lab FB-20261205-WORK-57244\nresource: tiny_pkg/asset.txt\nrule: the usage grant and the real path are handed to one holder together\nline-1: directory backend -> as_file yields the original file in place\nline-2: zip backend      -> every as_file scope gets its own extracted copy\nline-3: one holder exiting must never remove another live holder's file\nmarker-中文: 同一资源、各自作用域、退出互不影响\nend-of-asset\n"`
- `#36` **grant_issued** `reader-B`：签发使用权 `GRANT-002`（resource=`asset.txt`）
- `#37` **traversable_resolved** `reader-B`：`importlib_resources.files(...).joinpath(...)` 解析为 `zipfile._path.Path` → `artifacts/tiny_pkg.zip/tiny_pkg/asset.txt`
- `#38` **grant_and_path_handed** `reader-B`：**使用权与实际路径一并交给处理器** `GRANT-002` → `records/tmp/tmpc9ynn059asset.txt`
- `#39` **hold_acquired** `reader-B`：进入作用域并取得文件 `records/tmp/tmpc9ynn059asset.txt`（exists=True, size=461, sha256=`5ffa006db051`）
- `#40` **resource_read** `reader-B`：读取 [B-first-read] → `records/tmp/tmpc9ynn059asset.txt`，461 B，sha256=`5ffa006db051ed81`；实际内容（JSON 转义，全文见 transcript）：`"TINY_PKG SHARED ASSET — scope-lab FB-20261205-WORK-57244\nresource: tiny_pkg/asset.txt\nrule: the usage grant and the real path are handed to one holder together\nline-1: directory backend -> as_file yields the original file in place\nline-2: zip backend      -> every as_file scope gets its own extracted copy\nline-3: one holder exiting must never remove another live holder's file\nmarker-中文: 同一资源、各自作用域、退出互不影响\nend-of-asset\n"`
- `#41` **overlap_checkpoint**：重叠检查点 [A-and-B-overlapping]：reader-A→`records/tmp/tmphkyni3egasset.txt`(exists=True,sha=`5ffa006db051`); reader-B→`records/tmp/tmpc9ynn059asset.txt`(exists=True,sha=`5ffa006db051`)
- `#42` **denied_attempt_start** `reader-C-unapproved`：第三项 `reader-C-unapproved` 发起打开尝试；尝试前临时目录条目 2 个
- `#43` **access_denied** `reader-C-unapproved`：**未获准，拒绝打开**（AccessDenied: call 'reader-C-unapproved' is not approved for resource 'asset.txt'）；进入作用域=False；临时条目 before=['tmpc9ynn059asset.txt', 'tmphkyni3egasset.txt'] after=['tmpc9ynn059asset.txt', 'tmphkyni3egasset.txt']；新增临时副本=[]
- `#44` **processor_completed** `reader-B`：reader-B finishes its processing step and leaves normally first
- `#45` **scope_closed** `reader-B`：处理器侧句柄关闭（本持有者累计读取 1 次）
- `#46` **holder_exited** `reader-B`：**持有者退出后的文件状态** `reader-B` → `records/tmp/tmpc9ynn059asset.txt`：exists=False, is_file=False, size=None, sha256=`-`；私有临时目录现存条目=['tmphkyni3egasset.txt']
- `#47` **overlap_checkpoint**：重叠检查点 [after-B-exit-A-still-held]：reader-A→`records/tmp/tmphkyni3egasset.txt`(exists=True,sha=`5ffa006db051`)
- `#48` **resource_read** `reader-A`：读取 [A-read-after-B-exit] → `records/tmp/tmphkyni3egasset.txt`，461 B，sha256=`5ffa006db051ed81`；实际内容（JSON 转义，全文见 transcript）：`"TINY_PKG SHARED ASSET — scope-lab FB-20261205-WORK-57244\nresource: tiny_pkg/asset.txt\nrule: the usage grant and the real path are handed to one holder together\nline-1: directory backend -> as_file yields the original file in place\nline-2: zip backend      -> every as_file scope gets its own extracted copy\nline-3: one holder exiting must never remove another live holder's file\nmarker-中文: 同一资源、各自作用域、退出互不影响\nend-of-asset\n"`
- `#49` **processor_failure_point** `reader-A`：处理器在中途抛出失败：reader-A injected failure after peer departure；对端状态：`reader-B`
- `#50` **processor_raised** `reader-A`：异常穿过 `as_file` 作用域：`ProcessingFailure: reader-A injected failure after peer departure`
- `#51` **scope_closed** `reader-A`：处理器侧句柄关闭（本持有者累计读取 2 次）
- `#52` **holder_exited** `reader-A`：**持有者退出后的文件状态** `reader-A` → `records/tmp/tmphkyni3egasset.txt`：exists=False, is_file=False, size=None, sha256=`-`；私有临时目录现存条目=[]
- `#53` **post_exit_use_attempt** `reader-A`：退出后再次使用 `reader-A` → 被作用域拦截=True（holder reader-A scope has exited; the resource can only be used inside its own scope）
- `#54` **post_exit_use_attempt** `reader-B`：退出后再次使用 `reader-B` → 被作用域拦截=True（holder reader-B scope has exited; the resource can only be used inside its own scope）
- `#55` **scenario_end**：场景结束，实际离开顺序 `['reader-B', 'reader-A']`

| 离开序 | 持有者 | 记录路径（相对 lab） | 退出后 exists | size | sha256(12) |
| --- | --- | --- | --- | --- | --- |
| 1 | `reader-B` | `records/tmp/tmpc9ynn059asset.txt` | False | - | `-` |
| 2 | `reader-A` | `records/tmp/tmphkyni3egasset.txt` | False | - | `-` |

| 断言 | 结果 | 证据 |
| --- | --- | --- |
| `content.overlap-survivor-exits-first.reader-A.A-first-read` | ✅ PASS | reader-A [A-first-read] read 461 bytes sha256=5ffa006db051ed81 matches approved asset |
| `content.overlap-survivor-exits-first.reader-B.B-first-read` | ✅ PASS | reader-B [B-first-read] read 461 bytes sha256=5ffa006db051ed81 matches approved asset |
| `paths.overlap-survivor-exits-first.zip-distinct-private-copies` | ✅ PASS | zip holders got independent extracted files in records/tmp: records/tmp/tmphkyni3egasset.txt != records/tmp/tmpc9ynn059asset.txt |
| `content.overlap-survivor-exits-first.zip-copies-match-asset` | ✅ PASS | both extracted copies have the same sha256 as the directory package asset |
| `unapproved.overlap-survivor-exits-first.creates-no-temp-copy` | ✅ PASS | denial=AccessDenied; new temp entries around attempt=[] |
| `exit-cleanup.overlap-survivor-exits-first.reader-B.survivor-first` | ✅ PASS | zip temp copy records/tmp/tmpc9ynn059asset.txt removed after exit (state={'path': '/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57244/workspace/resource_scope_lab/records/tmp/tmpc9ynn059asset.txt', 'exists': False, 'is_file': False}) |
| `peer-survives.overlap-survivor-exits-first.reader-A.after-reader-B-exit` | ✅ PASS | peer file records/tmp/tmphkyni3egasset.txt still present while holder active (state={'path': '/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57244/workspace/resource_scope_lab/records/tmp/tmphkyni3egasset.txt', 'exists': True, 'is_file': True, 'size': 461, 'sha256': '5ffa006db051ed813f12ea9883d8f69acaf02e337e7ba4e161d16020303d74e6'}) |
| `content.overlap-survivor-exits-first.reader-A.A-read-after-B-exit` | ✅ PASS | reader-A [A-read-after-B-exit] read 461 bytes sha256=5ffa006db051ed81 matches approved asset |
| `survivor.overlap-survivor-exits-first.A-continues-reading-before-its-own-failure` | ✅ PASS | reader-A still reads correctly after reader-B's scope exited first |
| `exit-cleanup.overlap-survivor-exits-first.reader-A.failer-last` | ✅ PASS | zip temp copy records/tmp/tmphkyni3egasset.txt removed after exit (state={'path': '/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57244/workspace/resource_scope_lab/records/tmp/tmphkyni3egasset.txt', 'exists': False, 'is_file': False}) |
| `scope-closed.overlap-survivor-exits-first.reader-A` | ✅ PASS | read after scope exit raises ScopeClosedError |
| `scope-closed.overlap-survivor-exits-first.reader-B` | ✅ PASS | read after scope exit raises ScopeClosedError |
| `exit-order.overlap-survivor-exits-first` | ✅ PASS | observed departure order: ['reader-B', 'reader-A'] (reverse of 'overlap-failer-exits-first') |

#### 场景三 · 重入：外层作用域内嵌套打开同名资源，内层失败不外溢

> 重入：外层 reader-R-outer 处理中沿调用链再次获准打开同名资源的内层作用域 reader-R-inner；内层中途失败，外层继续

- `#57` **grant_issued** `reader-R-outer`：签发使用权 `GRANT-001`（resource=`asset.txt`）
- `#58` **traversable_resolved** `reader-R-outer`：`importlib_resources.files(...).joinpath(...)` 解析为 `zipfile._path.Path` → `artifacts/tiny_pkg.zip/tiny_pkg/asset.txt`
- `#59` **grant_and_path_handed** `reader-R-outer`：**使用权与实际路径一并交给处理器** `GRANT-001` → `records/tmp/tmpt7e9_qb4asset.txt`
- `#60` **hold_acquired** `reader-R-outer`：进入作用域并取得文件 `records/tmp/tmpt7e9_qb4asset.txt`（exists=True, size=461, sha256=`5ffa006db051`）
- `#61` **resource_read** `reader-R-outer`：读取 [outer-read-before-reentry] → `records/tmp/tmpt7e9_qb4asset.txt`，461 B，sha256=`5ffa006db051ed81`；实际内容（JSON 转义，全文见 transcript）：`"TINY_PKG SHARED ASSET — scope-lab FB-20261205-WORK-57244\nresource: tiny_pkg/asset.txt\nrule: the usage grant and the real path are handed to one holder together\nline-1: directory backend -> as_file yields the original file in place\nline-2: zip backend      -> every as_file scope gets its own extracted copy\nline-3: one holder exiting must never remove another live holder's file\nmarker-中文: 同一资源、各自作用域、退出互不影响\nend-of-asset\n"`
- `#62` **reentry_call** `reader-R-outer`：重入调用链 `reader-R-outer` → `reader-R-inner`：outer processor re-enters the approved resource path and opens a nested grant+hold
- `#63` **grant_issued** `reader-R-inner`：签发使用权 `GRANT-002`（resource=`asset.txt`）
- `#64` **traversable_resolved** `reader-R-inner`：`importlib_resources.files(...).joinpath(...)` 解析为 `zipfile._path.Path` → `artifacts/tiny_pkg.zip/tiny_pkg/asset.txt`
- `#65` **grant_and_path_handed** `reader-R-inner`：**使用权与实际路径一并交给处理器** `GRANT-002` → `records/tmp/tmp27j8p1n1asset.txt`
- `#66` **hold_acquired** `reader-R-inner`：进入作用域并取得文件 `records/tmp/tmp27j8p1n1asset.txt`（exists=True, size=461, sha256=`5ffa006db051`）
- `#67` **resource_read** `reader-R-inner`：读取 [inner-reentrant-read] → `records/tmp/tmp27j8p1n1asset.txt`，461 B，sha256=`5ffa006db051ed81`；实际内容（JSON 转义，全文见 transcript）：`"TINY_PKG SHARED ASSET — scope-lab FB-20261205-WORK-57244\nresource: tiny_pkg/asset.txt\nrule: the usage grant and the real path are handed to one holder together\nline-1: directory backend -> as_file yields the original file in place\nline-2: zip backend      -> every as_file scope gets its own extracted copy\nline-3: one holder exiting must never remove another live holder's file\nmarker-中文: 同一资源、各自作用域、退出互不影响\nend-of-asset\n"`
- `#68` **overlap_checkpoint**：重叠检查点 [outer-and-nested-inner-overlap]：reader-R-outer→`records/tmp/tmpt7e9_qb4asset.txt`(exists=True,sha=`5ffa006db051`); reader-R-inner→`records/tmp/tmp27j8p1n1asset.txt`(exists=True,sha=`5ffa006db051`)
- `#69` **denied_attempt_start** `reader-C-unapproved`：第三项 `reader-C-unapproved` 发起打开尝试；尝试前临时目录条目 2 个
- `#70` **access_denied** `reader-C-unapproved`：**未获准，拒绝打开**（AccessDenied: call 'reader-C-unapproved' is not approved for resource 'asset.txt'）；进入作用域=False；临时条目 before=['tmp27j8p1n1asset.txt', 'tmpt7e9_qb4asset.txt'] after=['tmp27j8p1n1asset.txt', 'tmpt7e9_qb4asset.txt']；新增临时副本=[]
- `#71` **processor_failure_point** `reader-R-inner`：处理器在中途抛出失败：re-entrant reader-R-inner failed mid-processing；对端状态：`reader-R-outer`
- `#72` **processor_raised** `reader-R-inner`：异常穿过 `as_file` 作用域：`ProcessingFailure: re-entrant reader-R-inner failed mid-processing`
- `#73` **scope_closed** `reader-R-inner`：处理器侧句柄关闭（本持有者累计读取 1 次）
- `#74` **holder_exited** `reader-R-inner`：**持有者退出后的文件状态** `reader-R-inner` → `records/tmp/tmp27j8p1n1asset.txt`：exists=False, is_file=False, size=None, sha256=`-`；私有临时目录现存条目=['tmpt7e9_qb4asset.txt']
- `#75` **overlap_checkpoint**：重叠检查点 [after-inner-exit-outer-still-held]：reader-R-outer→`records/tmp/tmpt7e9_qb4asset.txt`(exists=True,sha=`5ffa006db051`)
- `#76` **resource_read** `reader-R-outer`：读取 [outer-read-after-inner-failure] → `records/tmp/tmpt7e9_qb4asset.txt`，461 B，sha256=`5ffa006db051ed81`；实际内容（JSON 转义，全文见 transcript）：`"TINY_PKG SHARED ASSET — scope-lab FB-20261205-WORK-57244\nresource: tiny_pkg/asset.txt\nrule: the usage grant and the real path are handed to one holder together\nline-1: directory backend -> as_file yields the original file in place\nline-2: zip backend      -> every as_file scope gets its own extracted copy\nline-3: one holder exiting must never remove another live holder's file\nmarker-中文: 同一资源、各自作用域、退出互不影响\nend-of-asset\n"`
- `#77` **scope_closed** `reader-R-outer`：处理器侧句柄关闭（本持有者累计读取 2 次）
- `#78` **holder_exited** `reader-R-outer`：**持有者退出后的文件状态** `reader-R-outer` → `records/tmp/tmpt7e9_qb4asset.txt`：exists=False, is_file=False, size=None, sha256=`-`；私有临时目录现存条目=[]
- `#79` **post_exit_use_attempt** `reader-R-outer`：退出后再次使用 `reader-R-outer` → 被作用域拦截=True（holder reader-R-outer scope has exited; the resource can only be used inside its own scope）
- `#80` **post_exit_use_attempt** `reader-R-inner`：退出后再次使用 `reader-R-inner` → 被作用域拦截=True（holder reader-R-inner scope has exited; the resource can only be used inside its own scope）
- `#81` **scenario_end**：场景结束，实际离开顺序 `['reader-R-inner', 'reader-R-outer']`

| 离开序 | 持有者 | 记录路径（相对 lab） | 退出后 exists | size | sha256(12) |
| --- | --- | --- | --- | --- | --- |
| 1 | `reader-R-inner` | `records/tmp/tmp27j8p1n1asset.txt` | False | - | `-` |
| 2 | `reader-R-outer` | `records/tmp/tmpt7e9_qb4asset.txt` | False | - | `-` |

| 断言 | 结果 | 证据 |
| --- | --- | --- |
| `content.reentrancy-nested.reader-R-outer.outer-read-before-reentry` | ✅ PASS | reader-R-outer [outer-read-before-reentry] read 461 bytes sha256=5ffa006db051ed81 matches approved asset |
| `content.reentrancy-nested.reader-R-inner.inner-reentrant-read` | ✅ PASS | reader-R-inner [inner-reentrant-read] read 461 bytes sha256=5ffa006db051ed81 matches approved asset |
| `paths.reentrancy-nested.zip-distinct-private-copies` | ✅ PASS | zip holders got independent extracted files in records/tmp: records/tmp/tmpt7e9_qb4asset.txt != records/tmp/tmp27j8p1n1asset.txt |
| `content.reentrancy-nested.zip-copies-match-asset` | ✅ PASS | both extracted copies have the same sha256 as the directory package asset |
| `unapproved.reentrancy-nested.creates-no-temp-copy` | ✅ PASS | denial=AccessDenied; new temp entries around attempt=[] |
| `exit-cleanup.reentrancy-nested.reader-R-inner.nested-inner-fails` | ✅ PASS | zip temp copy records/tmp/tmp27j8p1n1asset.txt removed after exit (state={'path': '/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57244/workspace/resource_scope_lab/records/tmp/tmp27j8p1n1asset.txt', 'exists': False, 'is_file': False}) |
| `peer-survives.reentrancy-nested.reader-R-outer.after-reader-R-inner-exit` | ✅ PASS | peer file records/tmp/tmpt7e9_qb4asset.txt still present while holder active (state={'path': '/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57244/workspace/resource_scope_lab/records/tmp/tmpt7e9_qb4asset.txt', 'exists': True, 'is_file': True, 'size': 461, 'sha256': '5ffa006db051ed813f12ea9883d8f69acaf02e337e7ba4e161d16020303d74e6'}) |
| `content.reentrancy-nested.reader-R-outer.outer-read-after-inner-failure` | ✅ PASS | reader-R-outer [outer-read-after-inner-failure] read 461 bytes sha256=5ffa006db051ed81 matches approved asset |
| `reentry.reentrancy-nested.outer-survives-nested-failure` | ✅ PASS | outer holder still reads the asset after the nested re-entrant scope failed and exited |
| `exit-cleanup.reentrancy-nested.reader-R-outer.outer-last` | ✅ PASS | zip temp copy records/tmp/tmpt7e9_qb4asset.txt removed after exit (state={'path': '/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57244/workspace/resource_scope_lab/records/tmp/tmpt7e9_qb4asset.txt', 'exists': False, 'is_file': False}) |
| `scope-closed.reentrancy-nested.reader-R-outer` | ✅ PASS | read after scope exit raises ScopeClosedError |
| `scope-closed.reentrancy-nested.reader-R-inner` | ✅ PASS | read after scope exit raises ScopeClosedError |
| `exit-order.reentrancy-nested` | ✅ PASS | nested LIFO departure order: ['reader-R-inner', 'reader-R-outer'] |

## 四、跨后端与收尾断言


| 断言 | 结果 | 证据 |
| --- | --- | --- |
| `cross.zip-copy-exists-and-matches-directory-package` | ✅ PASS | artifacts/tiny_pkg.zip has 2 members; asset sha256 matches asset.txt |
| `cross.coverage.directory.overlap-failer-exits-first` | ✅ PASS | exit_order=['reader-A', 'reader-B']; denied_events=1; read_events=3; every read sha256=canonical |
| `cross.coverage.directory.overlap-survivor-exits-first` | ✅ PASS | exit_order=['reader-B', 'reader-A']; denied_events=1; read_events=3; every read sha256=canonical |
| `cross.coverage.directory.reentrancy-nested` | ✅ PASS | exit_order=['reader-R-inner', 'reader-R-outer']; denied_events=1; read_events=3; every read sha256=canonical |
| `cross.all-backend-checks-pass.directory` | ✅ PASS | 38/38 checks passed |
| `cross.coverage.zip.overlap-failer-exits-first` | ✅ PASS | exit_order=['reader-A', 'reader-B']; denied_events=1; read_events=3; every read sha256=canonical |
| `cross.coverage.zip.overlap-survivor-exits-first` | ✅ PASS | exit_order=['reader-B', 'reader-A']; denied_events=1; read_events=3; every read sha256=canonical |
| `cross.coverage.zip.reentrancy-nested` | ✅ PASS | exit_order=['reader-R-inner', 'reader-R-outer']; denied_events=1; read_events=3; every read sha256=canonical |
| `cross.all-backend-checks-pass.zip` | ✅ PASS | 42/42 checks passed |
| `cross.original-package-files-still-present-after-all-processing` | ✅ PASS | package_src/tiny_pkg/__init__.py and asset.txt exist with unchanged sha256 |

## 五、复现方式

```sh
# 在仓库根目录（使用仓库 .venv 的解释器）
.venv/bin/python resource_scope_lab/run_record.py

# 只跑一个后端（输出 JSON 到指定文件）
.venv/bin/python resource_scope_lab/run_record.py --backend zip --out records/runs/zip.json

# 可选：端到端 pytest 校验
.venv/bin/pytest resource_scope_lab/tests -q
```

运行结束后：`resource_scope_lab/records/REPORT.md`（本文件）、
`resource_scope_lab/records/transcript.json`（完整记录）。
目录包内原有文件与 `artifacts/tiny_pkg.zip` 均保持存在且哈希不变。
