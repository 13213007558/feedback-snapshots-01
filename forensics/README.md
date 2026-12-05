# html5lib 编码取证对照

同一个 HTML 文件里，既可能有源文件自带的 `<meta charset>`，也可能在导出时
被序列化器补写/改写一条声明。事后只看成品，已经分不清“当初到底用哪份编码
解码”。本目录提供一个**可运行、可独立复核**的取证脚本，把一次处理拆成三个
互不等同的阶段分别留证。

## 三个阶段的区分

| 阶段 | 发生时机 | html5lib 内部位置 | 观测内容 |
| --- | --- | --- | --- |
| 1. 输入探测 | 字节进入输入流、树尚未构建 | `HTMLBinaryInputStream.determineEncoding` | BOM / override / transport / 1024 字节 meta prescan / 默认编码，及 `tentative`/`certain` 置信度 |
| 2. 重新解析 | 解析器走到 head 内 meta | `HTMLBinaryInputStream.changeEncoding` | 同编码只把置信度升级为 certain；异编码 `seek(0)` 抛 `_ReparseException` 从头重读 |
| 3. 导出补声明 | 树序列化为字节 | `filters/inject_meta_charset.Filter` | head 无 meta 则**注入**，已有 meta 则**改写** charset；与解码编码无因果关系 |

关键点：阶段 3 写出的 `<meta charset=utf-8>` 记录的是**导出编码**，不保留
阶段 1/2 实际用什么编码解码的事实。`meta_rewrite_demo.json` 专门演示源声明
`gbk` 在导出 utf-8 时被直接改写成 `utf-8`。

脚本不修改库代码，只通过临时替换 `HTMLBinaryInputStream.changeEncoding`
（`ReparseRecorder` 上下文管理器）挂载观测点，退出时原样还原。

## 两份多语言样例

- `A_default_detect`：UTF-8 字节、无 BOM、无 override，meta 放在 1024 字节
  prescan 窗口之外，并固定 `useChardet=False`。初始探测落到 `windows-1252`
  （tentative），解析期遇到 meta 后**真正重读**为 utf-8（certain）。
- `B_explicit_input`：GBK 字节、源内无 meta，`override_encoding=gbk`
  直接锁定（certain），**不发生重读**。另存一份反面对照：同样字节关闭
  chardet 走默认路径，落到 windows-1252 产生 mojibake（单字节误解码不产生
  U+FFFD，所以用文本哈希而非替换字符数判定）。

固定 `useChardet`/`default_encoding` 是为了让结论不依赖宿主环境是否安装
chardet；在有/无 chardet 的解释器下结果一致。

## 使用

在仓库根目录执行：

```sh
python3 forensics/encoding_forensics.py run      # 生成样例、跑三阶段、落盘证据与工单
python3 forensics/encoding_forensics.py verify   # 仅凭工单+成品独立复核
```

测试：

```sh
python3 -m pytest forensics/tests/test_forensics.py -v
```

## 产物与“工单只存必要线索”

每个样例目录（`evidence/<case_id>/`）：

- `source_raw.bin` / `source_text.txt`：原始字节与原始 unicode 文本（完整证据）
- `decoded_text.txt` / `reread_text.txt`：首次解码文本、成品重读文本
- `product_injected.html` / `product_plain.html`：导出时注入/不注入 meta 的两份成品
- `report.json`：三阶段完整报告
- B 样例额外有 `counterfactual_text.txt`（默认路径误解码的 mojibake）

`tickets.json` 是工单，**只存哈希、编码名、事件标志等最小线索，不含任何正文
片段**（测试断言正文字符串不出现在工单里）。它通过三组 SHA-256 把成品锚定到
当时的输入与解码结果：`input_byte_sha256`、`decoded_text_sha256`、
`product_byte_sha256`。

## 独立复核方式

- 从**原文本**：`source_text.txt` 与 `decoded_text.txt` 可逐字比对。
- 从**实际采用编码**：工单的 `initial_encoding`/`adopted_encoding`/
  `reparse_events`，配合 `verify` 用相同探测参数重跑核对。
- 从**成品标签**：`extract_meta_charset` 只做字节级正则，不依赖 html5lib，
  可独立读出成品 head 里的 charset 字面值，并验证字节能被该编码无错解码。

## 仅剩历史成品时的证据边界

`verify` 在删除全部原始侧文件后仍可运行，只基于工单 + 成品字节：

- **可证明**：成品当前字节的真实编码（试解码 + BOM）、head 内 meta charset
  的字面值、成品文本是否自洽、成品哈希是否与工单一致。
- **不可证明**：当初输入用什么编码解码、是否发生过重读、meta 是源文件自带
  还是导出时注入/改写、原始文本内容。
- **工单的局限**：工单能用哈希把成品锚定到当时的输入字节与解码文本，但工单
  本身不证明来源真实性，需要配合保管链（chain of custody）使用；若连工单也
  丢失，则只剩成品自描述信息，历史解码过程无法还原。
