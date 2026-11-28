# DICOM 证据链核验最小实验（合成像素）

值班场景：影像归档收到一份“整文件字节摘要不同、但解码后像素相同”的 DICOM，
需要判断它能否并入同一份证据链。本实验用 8×8、16 位、MONOCHROME2 的合成像素，
在本机用 pydicom 的标准读写流程构造三个对象，把“无损变换 / 对象标识 / 影响
解释的元数据”三层证据分开，并全部落盘后**重新从磁盘读取**取证。

## 三个对象

| 文件 | 传输语法（封装层） | RescaleIntercept（解释层） | 像素 | UID |
|---|---|---|---|---|
| `dcm/A_original_implicit.dcm` | 1.2.840.10008.1.2 Implicit VR LE，未压缩 | -1024 | 同一组合成样本 | 三者相同（刻意保留） |
| `dcm/B_lossless_deflated.dcm` | 1.2.840.10008.1.2.1.99 Deflated Explicit VR LE（一次无损变换） | -1024 | 同一组合成样本 | 相同 |
| `dcm/C_meta_intercept.dcm` | 1.2.840.10008.1.2（与 A 同封装） | **0（改动项）** | 同一组合成样本 | 相同 |

- 合成像素为确定值：`sample(r,c) = r*8 + c`（uint16，范围 0..63），无随机来源。
- 唯一一次“无损变换”是 A→B：仅改变传输语法/VR 与 zlib(deflate) 封装，像素逐位保留。
- C 只改一个**确实影响解释**的属性 `RescaleIntercept`（-1024 → 0），封装和像素都不动。
- 三个对象的 SOP/Series/Study UID 刻意保持一致，用于检验“同 UID 能证明什么”。

## 三层证据分别能证明什么

1. 字节/封装层（整文件 SHA-256）
   - 只覆盖磁盘上的全部字节：前缀、文件元信息、数据集编码、像素编码方式。
   - 任何无损重封装（改 VR、改传输语法、deflate/JPEG-LS/J2K 无损压缩）都会改摘要，
     即使一个像素位都没变。本实验 A、B、C 的整文件摘要两两不同，正是预期。
   - 结论：整文件摘要不同，**既不能否定像素相同，也不能证明对象相同**；它只证明字节流不同。

2. 像素层（解码 `pixel_array` 与原始 `PixelData` 帧字节 SHA-256）
   - A/B/C 的原始帧字节与解码像素哈希完全一致（见 manifest），证明三个文件承载的
     存储样本逐位相同。
   - 这能证明“影像采样值未被改变”，但**不能证明临床解释相同**：解释取决于下一层。

3. 意义/解释层与对象标识
   - 解释/测量类：`RescaleSlope/Intercept/Type`、`PhotometricInterpretation`、
     `PixelSpacing`、方向/位置、位深/像素表示等。它们决定同样的存储值映射成什么物理量。
   - 仅呈现类：`WindowCenter/Width` 等显示 LUT，只影响渲染观感，不改测量值。
   - 标识类：SOP/Series/Study Instance UID 只是标签。同 UID 不代表同一对象——UID 可被
     原样复制（本实验 C 即如此）；不同 UID 则按 DICOM 规则就是不同实例。UID 不是完整性证明。

## 实测关键结果（详见 out/manifest.json 与 out/verification_run.log）

- A vs B（无损变换）：整文件哈希不同；原始/解码像素哈希相同；传输语法不同；
  数据集元素逐项比对**零差异**；解释层、呈现层、UID 全部相同。
  - file_meta 中仅 `TransferSyntaxUID` 变化（及其自动派生的 FileMetaInformationGroupLength）。
- A vs C（元数据改动）：整文件哈希不同；原始/解码像素哈希相同；传输语法相同；
  数据集元素**只有** `RescaleIntercept` 一项变化（-1024.0 → 0.0）。
- 解释影响量化：同一个存储样本值 50，
  - A、B：`1*50 + (-1024) = -974` HU
  - C：`1*50 + 0 = 50`
  - 像素逐位相同，但物理量相差 1024，可能把“空气/低密度”读成“软组织”级别的值。

## 可复核结论（针对“能否并入同一份证据链”）

- 可以并入的前提（缺一不可）：
  1. 用受信任的独立参考/原件锚定来源，而不是只比对两个来件之间的哈希；
  2. 证明字节差异来自**可记录、可复现的无损重封装**，并逐位核对解码像素（本实验 A↔B 范式）；
  3. 逐属性核对解释/测量类元数据一致；呈现类（窗宽窗位）可单独标注，不阻断；
  4. 核对身份 UID 的分配权威与实例关系；同 UID 仅作关联线索，需结合来源与签名判断。
- 本实验的 C 表明：即便像素和 UID 都相同，只要解释类元数据被改，临床含义就变，
  这类副本**不能**直接并入同一解释结论，必须对解释层独立确认。
- 因此“字节摘要不同 + 解码像素相同”本身不足以并链；它只满足像素层条件，
  还需补齐封装变换记录与解释层/身份层的独立证据。

## 当前证据仍缺什么（本实验刻意未提供，真实归档须补）

- 受信任原件及其来源哈希/出处（没有可追溯的“真源”锚点）；
- 数字签名（DICOM Digital Signatures / 外部签名）与受信时间戳；
- 保管链/审计日志（谁、何时、用何工具、以何参数做的变换）；
- 变换软件与编解码器版本、参数记录（本次仅记录 pydicom 版本，未做多解码器交叉验证）；
- 对解释类属性的独立背书；以及 UID 分配权威确认，防止 UID 被复制冒用。

## 复现步骤

仓库根目录已含 pydicom 源码（src/pydicom）与 .venv（含 numpy、zlib）。
沙箱下 pydicom 首次导入需可写 HOME，故将 HOME 指向临时目录。

```sh
# 仓库根目录执行
export WS="$PWD"
export HOME="${TMPDIR:-/tmp}/fakehome"; mkdir -p "$HOME"
# 1) 生成三个 DICOM（确定性 UID 与像素，可重复构建）
PYTHONPATH="$WS/src" "$WS/.venv/bin/python" dicom-evidence-demo/build_demo.py
# 2) 只读重读取证，生成 out/manifest.json 并打印报告
PYTHONPATH="$WS/src" "$WS/.venv/bin/python" dicom-evidence-demo/verify_demo.py | tee dicom-evidence-demo/out/verification_run.log
# 3) 用系统工具独立复核整文件摘要（不依赖 pydicom）
shasum -a 256 dicom-evidence-demo/dcm/*.dcm
```

说明：本对象为最小化合成数据集，用于演示分层证据，不声称满足完整 CT IOD 的所有
类型化模块约束；真实归档的合规校验需按对应 IOD 与机构策略另行执行。
