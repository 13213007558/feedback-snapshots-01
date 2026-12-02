# 虚拟归档目录的已批准快照（FB-20261203-WORK-57114）

本目录是任务「支持工具把 zip 当作只读目录访问……把审阅批准绑定到当时那份目录视图……改名」的可运行交付。它基于仓库内的 rubyzip（`../lib`，无需额外运行时依赖）实现了一个很小的治理工具 `approved_zip_view.rb`，并用 `run_scenario.rb` 端到端跑通：建一个只有 5 个普通成员的小归档 → 枚举并生成旧清册 → 批准一次列表 → 另一个更新过程把其中一个成员改名 → 重新枚举得到新枚举 → 用新旧批准分别做实际打开，全部决策落盘为证据。

## 要证明的安全性质

- zip 被当作只读目录视图访问：枚举结果里既有真实成员，也有由后代路径合成的父目录。示例归档不含任何显式目录条目，只有 `README.md`、`VERSION`、`docs/guide.txt`、`docs/notes/todo.txt`、`assets/logo.svg`；枚举因此合成出 `docs`、`docs/notes`、`assets` 三个目录节点，每个节点带 `synthesized_from_descendants: true` 和 `derived_from` 后代清单。这与 `lib/zip/filesystem/dir.rb` 中 `Dir#foreach` 用 `^<escaped-dir>([^/]+)$` 扫描全部条目名、只从真实成员名推导 immediate children 的机制一致。
- 审阅批准绑定到**当时那份完整目录视图**：清册为每个真实成员记录 `size/crc32/sha256`，并对规范化后的视图身份（目录节点及合成标记 + 全部成员指纹）计算 `view_digest`（`sha256:`）。批准记录 `approval-v1.json` 内嵌完整清册并保存 `bound_view_digest`；批准库 `evidence/approval-store/` 是 append-only 的（`approvals.jsonl` + `approvals/*.json` + `manifests/<digest>.json`），版本变化后旧清册、旧批准仍可按摘要或 ID 查询。
- 打开时以**读时重新枚举的当前归档**为准做一致版本校验，而不是信任调用方带来的旧列表：放行要求同时满足 (1) 当前视图摘要等于批准绑定摘要（同一视图版本）、(2) 请求路径在冻结清册的文件列表中、(3) 读回内容的 sha256 与清册指纹一致。任一不满足即 fail-closed，返回稳定的 `reason_code` 并以退出码 2 拒绝；拒绝时不向调用方交付成员内容。
- 改名场景的结论：更新过程通过 rubyzip 真实的 `Zip::File#rename`（`lib/zip/file.rb`，中央目录删除旧条目、改名后重新加入，块关闭时 `commit` 原子替换归档）把 `docs/guide.txt` 改名为 `docs/guide-renamed.txt`，内容字节不变。改名后视图摘要从 `sha256:43ce2ae1…aaa31065` 变为 `sha256:cb7043dc…2e256`；旧批准 `apv-43ce2ae11b8bb7ce` 对当前（v2）归档打开旧路径被拒绝（`STALE_APPROVAL_MEMBER_RENAMED_OR_REMOVED`），用旧批准打开改名后的新路径也被拒绝（`STALE_APPROVAL_PATH_NOT_IN_APPROVED_VIEW`）。对新枚举重新批准得到 `apv-cb7043dcfadfa7c4`，其后打开 `docs/guide-renamed.txt` 放行且内容指纹与新清册一致。

## 交付物（以这三份为准）

- 旧清册：`evidence/old-manifest-v1.json` —— 批准时冻结的 v1 目录视图完整清单（含合成父目录与成员指纹、`view_digest`）。
- 新枚举：`evidence/new-enumeration-v2.json` —— 改名更新后对当前归档的重新枚举。
- 实际打开结果：`evidence/open-results.json` —— 6 次打开尝试的完整结构化结果（允许/拒绝、原因码、各项校验、读回 sha256 与内容预览）；逐用例结果在 `evidence/open-cases/O1..O6*.json`，实际读出的字节保存在 `evidence/opened/`。

辅助证据：`evidence/scenario-verdict.json`（19 项机器校验全部通过）、`evidence/run-transcript.txt`（每个子进程的命令、退出码与输出）、`evidence/approval-v1.json` / `evidence/approval-v2.json`（两份批准记录）、`evidence/registry-query.json`（变更后查询旧批准/旧清册的结果）、`evidence/archives/archive.zip`（最终为改名后的 v2 live 归档）与 `evidence/archives/archive-v1.zip`（批准时刻的不可变副本）、`evidence/approval-store/`（可查询的批准/清册注册表）。

## 结果矩阵（本次运行）

| 用例 | 批准 | 读取目标 | 请求成员 | 结果 | 原因码 |
| --- | --- | --- | --- | --- | --- |
| O1 | `apv-43ce2ae11b8bb7ce` (v1) | `archive.zip`（更新前 v1） | `docs/guide.txt` | allow | `APPROVED_VIEW_VERSION_MATCH` |
| O2 ★ | `apv-43ce2ae11b8bb7ce` (v1) | `archive.zip`（改名后 v2） | `docs/guide.txt`（旧名） | deny | `STALE_APPROVAL_MEMBER_RENAMED_OR_REMOVED` |
| O3 | `apv-43ce2ae11b8bb7ce` (v1) | `archive.zip`（v2） | `docs/guide-renamed.txt`（新名） | deny | `STALE_APPROVAL_PATH_NOT_IN_APPROVED_VIEW` |
| O4 | `apv-43ce2ae11b8bb7ce` (v1) | `archive-v1.zip`（保留的批准版本） | `docs/guide.txt` | allow | `APPROVED_VIEW_VERSION_MATCH` |
| O5 | `apv-cb7043dcfadfa7c4` (v2) | `archive.zip`（v2） | `docs/guide-renamed.txt` | allow | `APPROVED_VIEW_VERSION_MATCH` |
| O6 | `apv-cb7043dcfadfa7c4` (v2) | `archive.zip`（v2） | `docs/guide.txt`（旧名） | deny | `PATH_NOT_COVERED_BY_APPROVAL` |

O4 是版本一致性的对照：同一份旧批准指向字节保留的 v1 归档时视图摘要复现，因而仍可读到批准时的旧成员；它不能借旧批准读到 v2 里被换掉的成员（O2/O3）。O6 说明新批准同样不覆盖已从新视图消失的旧路径。测试 `approved_zip_view_test.rb` 还覆盖了同路径内容被替换时的 `STALE_APPROVAL_MEMBER_CONTENT_REPLACED`、未知批准、路径穿越拒绝、容器改名不改变目录视图摘要、注册表追加查询等分支。

## 复现

在仓库根目录（`approved-snapshot-demo/` 的上一级）执行：

```sh
# 任务指定的 Ruby 3.3 + rubyzip 反馈环境（会通过 bundle 使用 .feedback/Gemfile）
sh .feedback/ruby-env.sh ruby approved-snapshot-demo/run_scenario.rb

# 或直接用任意能加载仓库 lib/zip 的 Ruby（工具会自动把 ../lib 加入 load path）
ruby approved-snapshot-demo/run_scenario.rb
```

驱动会先清空并重建 `approved-snapshot-demo/evidence/`，然后以独立 CLI 子进程依次执行 `create-v1`、`enumerate`、`approve`、`open`、`update-rename`、再次 `enumerate`/`approve`、打开矩阵和注册表查询，最后写出 `scenario-verdict.json`；任一安全断言不满足时驱动以非零码退出。固定夹具的视图摘要与成员指纹是内容派生的，重复运行保持不变；时间戳与 zip 容器字节哈希会因打包时间不同而变化。

单独运行自动化测试：

```sh
sh .feedback/ruby-env.sh ruby approved-snapshot-demo/approved_zip_view_test.rb
```

也可以手动使用 CLI（子命令与参数见 `approved_zip_view.rb` 末尾用法），例如：

```sh
ruby approved-snapshot-demo/approved_zip_view.rb enumerate --zip <archive.zip> --out manifest.json
ruby approved-snapshot-demo/approved_zip_view.rb approve --manifest manifest.json --store store --approver reviewer
ruby approved-snapshot-demo/approved_zip_view.rb open --zip <archive.zip> --store store \
  --approval apv-<digest16> --path docs/guide.txt --out result.json
```

## 设计边界

- 本交付是围绕 rubyzip 的参考治理工具与受控场景，不修改 rubyzip 库本身；所有归档读写/改名都走 `Zip::OutputStream` 与 `Zip::File` 真实 API。
- 授权策略是“视图快照严格绑定 + 成员读时指纹”的 fail-closed 模型：视图换版后旧批准对当前 live 归档的一切打开都被拒绝（不仅是改名成员），旧清册/批准与旧版本归档则保留可查、可读（O4）。若业务希望旧批准对“未变化成员”仍逐成员放行，可把 `Gate` 的首条 `view_match` 条件放宽为仅要求请求成员的路径与指纹连续匹配；当前实现选择更严格、更贴合“批准绑定当时那份目录视图、快照与读取目标必须同一版本”的语义。
- 工具只读取归档内容做校验与（放行后的）字节交付，不把 zip 解压到文件系统；`--save-bytes` 仅把已授权打开的内容写入证据目录。
