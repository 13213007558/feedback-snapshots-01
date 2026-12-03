# 位字段取证：把一个标志位指认回原始字节

基线：`dissect.cstruct` 0.1.dev119+g0caa11f30，Python 3.12。复跑：

```
NO_COLOR=1 .venv/bin/python forensics-bitfield/bitfield_prototype.py
```

被测结构（同一份定义，两份字节序输入）：

```c
struct evidence {
    uint16  flag : 12;   // 跨字节字段：12 位，单个字节装不下
    uint16  mode : 3;    // 与 flag 共用同一个 uint16 存储单元（12+3=15 位）
                         // 单元尾部剩 1 个未用位
    uint32  word;        // 紧接的普通字段：关闭位单元，按单元边界对齐
    uint8   tail;        // 普通字节
};
```

两份输入解出**同一组数值** `flag=0xABC mode=5 word=0x01020304 tail=0x7E`，但 `flag`
落在**不同原位**。普通 hex 转储保持库原样，不作改动。

## 普通转储（保留）

```
little-endian 图像:                big-endian 图像:
00000000  bc 5a 04 03 02 01 7e     00000000  ab ca 01 02 03 04 7e
          .Z....~                            ......~
```

## 人工可算位图（逐位标注：F=flag 有效位 M=mode 有效位 P=单元尾填充 W/T=普通字节）

LE，物理位按 bit7→bit0 排列，逻辑位号 = 字节序低位优先：

```
偏移  hex   bit7 ... bit0        类别 (MSB->LSB)
 +0   bc    1 0 1 1 1 1 0 0      F F F F F F F F
 +1   5a    0 1 0 1 1 0 1 0      P M M M F F F F
 +2   04    0 0 0 0 0 1 0 0      W W W W W W W W
 +3   03    0 0 0 0 0 0 1 1      W W W W W W W W
 +4   02    0 0 0 0 0 0 1 0      W W W W W W W W
 +5   01    0 0 0 0 0 0 0 1      W W W W W W W W
 +6   7e    0 1 1 1 1 1 1 0      T T T T T T T T
flag=0xABC 来源：低半字节 C 在 byte0(0xbc)，高半字节 AB 在 byte1(0x5a) 低 4 位
```

BE，逻辑位号 = 字节序高位优先（字节内从 MSB 起编号）：

```
偏移  hex   bit7 ... bit0        类别 (MSB->LSB)
 +0   ab    1 0 1 0 1 0 1 1      F F F F F F F F
 +1   ca    1 1 0 0 1 0 1 0      F F F F M M M P
 +2   01    ...                  W（普通 uint32，整字节）
 +6   7e    ...                  T（普通 uint8）
flag=0xABC 来源：高半字节 AB 在 byte0(0xab)，低半字节 C 在 byte1(0xca) 高 4 位
```

复核员据此可在原件上逐位指认：`F/M` 是有效位，`P` 是存储单元尾部填充，
`W/T` 是普通字段的整字节，不属于任何位字段。

## 人工回放（纸笔即可，与库无关）

LE：单元 `U = int.from_bytes(bc 5a, little) = 0x5ABC`
- `flag = U & 0xFFF = 0xABC`；`U >>= 12` 后 `mode = U & 0x7 = 5`；bit15 未消费=填充。

BE：单元 `U = int.from_bytes(ab ca, big) = 0xABCA`
- `flag = (U >> 4) & 0xFFF = 0xABC`；`mode = (U >> 1) & 0x7 = 5`；bit0 未消费=填充。

普通字段从单元边界继续：`word = int.from_bytes(字节2..5, 字节序)`，`tail = 字节6`。
原型断言该手算结果与两种后端完全一致，且 `bytes(obj)` 回写等于原始输入。

## 三条决定有效区间的规则（源码定位）

- 存储单元：连续、同类型的位字段共享一个宽度为类型大小的单元；`BitBuffer` 一次读入整个
  单元（`bitbuffer.py:22-29`）。本例 `flag+mode` 共 15 位，单元仍是完整 `uint16`，占字节 0..1。
- 字节序决定单元内取位方向：LE 从 LSB 端取（`& 掩码` 后 `>>=`，`bitbuffer.py:40-43`）；
  BE 从 MSB 端取（`bitbuffer.py:44-47`）。同一逻辑值因此映射到不同物理位/字节。
- 下一个普通字段关闭并结算单元：读取遇普通字段 `bit_buffer.reset()`（`types/structure.py:294-295`），
  写入先 `flush()`（`types/structure.py:340-342`）。未用完的尾部位成为**填充**，普通字段从单元
  之后开始；若 `align=True`，再按字段对齐补洞——本例 `word` 偏移由 2 推到 4，结构 7→12 字节。
- 跨单元不是换单元而是直接拒绝：剩余位放不下即 `Straddled bit fields are unsupported`
  （`types/structure.py:234-235`、`bitbuffer.py:37-38`），在 `load` 阶段报错，不产生歧义数据。

## 编译与解释能否提供相同证据

能，且是**同一份语义的两种执行方式**，证据强度相同：

- 解释态由 `BitBuffer` 即时算；编译态由 `compiler.py` 用 `exec` 生成 **Python 代码**，
  逐字复刻相同掩码/移位，并不调用系统 C 编译器或 C ABI。生成代码可经
  `结构._read.__source__` 直接取出取证，本例含：
  `& 4095`(0xFFF)、`>>= 12`、`(>> 4) & 4095`、`& 7`、`(>> 1) & 7`、`stream.read(5)`。
- 原型对两份输入分别跑 `compiled=False/True`，数值一致、回写一致、跨单元报错一致；
  仓库 `tests/test_bitfield.py::test_compiled_bits` 对 `</>/!/@/=` 五种字节序做了同样等价校验。
- 边界说明：这里的“编译”是 Python 代码生成，不是原生 C 布局，因此不受本机 C ABI 位字段
  实现差异影响，跨平台结论稳定。若要的是**本机 C ABI** 证据，需要另写独立 C 程序用
  `clang/gcc` 编译运行——那是另一套规则源，不能由 cstruct 的两种模式互相替代。

## 同值异位（核心取证结论）

| 输入 | 字节序 | 单元整数 | flag 物理位置 | mode 物理位置 | 填充位 | 普通字段 |
|------|--------|----------|----------------|----------------|--------|----------|
| `bc 5a …` | LE | 0x5ABC | byte0 全 8 位 + byte1 低 4 位 | byte1 位12..14 | byte1 bit15 | word@2, tail@6 |
| `ab ca …` | BE | 0xABCA | byte0 全 8 位 + byte1 高 4 位 | byte1 位1..3 | byte1 bit0 | word@2, tail@6 |

两者 `flag` 都等于 `0xABC`，但有效位所在字节不同；这正说明“数值相同”不足以定位，
必须结合存储单元宽度、字节序和普通字段对齐才能在原件上指认。
