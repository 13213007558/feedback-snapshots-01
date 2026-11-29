# 合作方审查副本：基于实际 OPC 关系的外发裁剪演示

用一个本地小型 OPC（`.docx`）包演示文档服务如何在**不改动源文件、保留源文件完整关系**的前提下，
仅按包内**实际可达关系**决定外发副本的删减范围。

## 策略（裁剪判定发生在“关系边”上，而非文件名黑名单）

- 可直接外发：正文部件、共有图片、页眉/评论文字、核心与扩展属性。
- 须单独批准（演示中一律切断该关系边）：
  1. **页眉引用中的内部材料**——页眉部件发出的 `image` 关系；
  2. **评论附件**——`oleObject` 关系（评论正文本身保留）。
- 切断上述边后，从包根 `_rels/.rels` 重新做 BFS 可达性遍历；
  变得不可达的部件才物理删除，并同步：
  - 重写对应 `.rels`（移除被拒 rId）；
  - 剥离存活 XML 中引用失效 rId 的 `w:drawing`/`w:pict` 包装元素；
  - 收敛 `[Content_Types].xml` 的 Override/Default，杜绝悬空登记。

## 源包关系图（13 个成员，完整保留于 source_package.docx）

```
/ ──officeDocument──> /word/document.xml
/ ──core-properties──> /docProps/core.xml
/ ──extended-properties──> /docProps/app.xml
/word/document.xml ──image(rId1)──> /word/media/shared_logo.png   # 正文两处 inline drawing 共用同一 rId1
/word/document.xml ──header(rId2)──> /word/header1.xml
/word/document.xml ──comments(rId3)──> /word/comments.xml
/word/header1.xml ──image(rId1)──> /word/media/internal_memo.png       # 内部材料，须批准 → 切断
/word/comments.xml ──oleObject(rId1)──> /word/embeddings/internal_evidence.bin  # 评论附件，须批准 → 切断
```

“两处共用引用”：`document.xml` 含两个 `w:drawing`，其 `a:blip` 均为 `r:embed="rId1"`，
指向同一个 `shared_logo.png`。可达性遍历对该部件只保留一次（去重由集合语义保证）。

## 外发结果（review_package.docx，11 个成员）

- 保留：正文（含两段共有图片引用）、`shared_logo.png`（仅 1 份）、页眉文字（内部图已剥离）、
  评论文字（附件已剥离）、docProps 及全部关系/内容类型骨架。
- 删除（切断边后不可达）：`word/media/internal_memo.png`、`word/embeddings/internal_evidence.bin`。

## 三类交付证据

- `review_filelist.txt`：对 `review_package.docx` **重新解包**得到的文件列表（大小 + CRC）。
- `review_reachability.txt`：源包全部关系边、策略判定、裁剪后可达集合与被剔除部件。
- `review_body_text.txt`：用 python-docx/lxml 从外发包提取的**实际正文/页眉/评论文字**，
  证明外发内容仅含公开文本，且两张正文图片仍共用 `rId1`。
- `verification.txt`：13 项硬校验结果（zip 完整性、XML 合法性、无悬空关系/rId、
  内容类型一致、内部标记字节零泄漏、共享图去重、删除集合精确匹配等）。
- `review_pkg/`：重新解包后的目录树，可直接人工核查。

## 复现

在仓库根目录，使用随仓库的虚拟环境：

```sh
.venv/bin/python deliverables/build_source.py    # 生成 source_package.docx
.venv/bin/python deliverables/make_review.py     # 按关系可达性生成 review_package.docx
.venv/bin/python deliverables/verify_review.py   # 重新解包并产出全部证据 + 校验
```

两个写包脚本使用固定 ZipInfo 时间戳，产物字节级可复现；裁剪过程只读源包，
源包 sha256 在裁剪前后保持不变（见 `verification.txt`）。
