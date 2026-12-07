"""
make_cfb.py — 生成一个最小且合规的 OLE2/CFB(v3, 512B 扇区) 文档。

背景: 仓库样本 tests/images/test-ole-file.doc 只有 1 个迷你流,
无法验证“多个小流共享同一底层 ministream”时的写隔离。本脚本按
[MS-CFB] 手工构造等价正常文档, 供 olefile 0.47 解析与同长写入测试:

  - MiniA(100B) / MiniB(128B) / MiniC(200B): 三个 <4096B 小流, 全部
    落在根存储的同一个 ministream 容器(扇区 0..2)内, 经 MiniFAT 链接。
  - Normal(5120B): 一个 >=4096B 的普通流, 走常规 FAT 链(独立扇区)。

布局(逻辑扇区号, 文件偏移 = 512*(sect+1)):
  0..2   ministream 容器 (1536B = 24 个 64B 迷你扇区, 仅前 7 个被使用)
  3      MiniFAT 扇区
  4..5   Directory 扇区链 (5 个条目, 2 扇区)
  6      FAT 扇区
  7..16  Normal 普通流 (10 扇区 = 5120B)
"""
import struct

SECTOR = 512
MINI = 64
CUTOFF = 4096
ENDOFCHAIN = 0xFFFFFFFE
FREESECT = 0xFFFFFFFF
FATSECT = 0xFFFFFFFD
NOSTREAM = 0xFFFFFFFF
STGTY_STREAM = 2
STGTY_ROOT = 5
MAGIC = b'\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1'
DIRENTRY_FMT = '<64sHBBIII16sIQQIII'
HEADER_FMT = '<8s16sHHHHHHLLLLLLLLLL'

MINI_CONTAINER = [0, 1, 2]
MINIFAT_SECT = 3
DIR_SECTS = [4, 5]
FAT_SECT = 6
NORMAL_SECTS = list(range(7, 17))
NB_SECT = 17


def name_field(name):
    raw = name.encode('utf-16-le') + b'\x00\x00'
    return raw.ljust(64, b'\x00'), len(raw)


def direntry(name, etype, color, left, right, child, start, size):
    nraw, nlen = name_field(name)
    return struct.pack(DIRENTRY_FMT, nraw, nlen, etype, color, left, right,
                       child, b'\x00' * 16, 0, 0, 0, start,
                       size & 0xFFFFFFFF, (size >> 32) & 0xFFFFFFFF)


def build():
    mini_a = bytes(((i * 7 + 0x11) & 0xFF for i in range(100)))
    mini_b = bytes(((i * 5 + 0x22) & 0xFF for i in range(128)))
    mini_c = bytes(((i * 3 + 0x33) & 0xFF for i in range(200)))
    normal = bytes(((i + 0x44) & 0xFF for i in range(5120)))

    # ministream: MiniA@mini0 (100B), MiniB@mini2 (128B), MiniC@mini4 (200B)
    ministream = bytearray(SECTOR * len(MINI_CONTAINER))
    ministream[0:100] = mini_a
    ministream[128:256] = mini_b
    ministream[256:456] = mini_c

    # MiniFAT 链: A 0->1; B 2->3; C 4->5->6
    minifat = [FREESECT] * (SECTOR // 4)
    minifat[0] = 1
    minifat[1] = ENDOFCHAIN
    minifat[2] = 3
    minifat[3] = ENDOFCHAIN
    minifat[4] = 5
    minifat[5] = 6
    minifat[6] = ENDOFCHAIN
    minifat_sect = b''.join(struct.pack('<L', x) for x in minifat)

    # FAT 链
    fat = [FREESECT] * (SECTOR // 4)
    for s in MINI_CONTAINER:
        fat[s] = ENDOFCHAIN
    fat[MINIFAT_SECT] = ENDOFCHAIN
    fat[DIR_SECTS[0]] = DIR_SECTS[1]
    fat[DIR_SECTS[1]] = ENDOFCHAIN
    fat[FAT_SECT] = FATSECT
    for i, s in enumerate(NORMAL_SECTS):
        fat[s] = ENDOFCHAIN if i == len(NORMAL_SECTS) - 1 else NORMAL_SECTS[i + 1]
    fat_sect = b''.join(struct.pack('<L', x) for x in fat)

    # Directory: SID0 root, 1 MiniA, 2 MiniB, 3 MiniC, 4 Normal
    entries = [
        direntry('Root Entry', STGTY_ROOT, 0, NOSTREAM, NOSTREAM, 2,
                 MINI_CONTAINER[0], len(ministream)),
        direntry('MiniA', STGTY_STREAM, 1, NOSTREAM, NOSTREAM, NOSTREAM, 0, 100),
        direntry('MiniB', STGTY_STREAM, 1, 1, 3, NOSTREAM, 2, 128),
        direntry('MiniC', STGTY_STREAM, 1, NOSTREAM, 4, NOSTREAM, 4, 200),
        direntry('Normal', STGTY_STREAM, 1, NOSTREAM, NOSTREAM, NOSTREAM,
                 NORMAL_SECTS[0], 5120),
    ]
    dir_data = (b''.join(entries)).ljust(SECTOR * len(DIR_SECTS), b'\x00')

    # Header (512B); DIFAT[0] 指向唯一 FAT 扇区
    header = struct.pack(
        HEADER_FMT,
        MAGIC, b'\x00' * 16, 0x003E, 3, 0xFFFE, 9, 6, 0, 0,
        0,                       # num_dir_sectors (v3 必须为 0)
        1,                       # num FAT sectors
        DIR_SECTS[0],            # first dir sector
        0,                       # transaction signature
        CUTOFF,                  # mini stream cutoff
        MINIFAT_SECT,            # first mini FAT
        1,                       # num mini FAT sectors
        ENDOFCHAIN, 0,           # DIFAT start/count (无额外 DIFAT 扇区)
    )
    difat = [FREESECT] * 109
    difat[0] = FAT_SECT
    header += b''.join(struct.pack('<L', x) for x in difat)
    header = header.ljust(SECTOR, b'\x00')

    sectors = {**{s: bytes(ministream[s * SECTOR:(s + 1) * SECTOR])
                  for s in MINI_CONTAINER},
               MINIFAT_SECT: minifat_sect,
               DIR_SECTS[0]: dir_data[:SECTOR],
               DIR_SECTS[1]: dir_data[SECTOR:],
               FAT_SECT: fat_sect}
    for i, s in enumerate(NORMAL_SECTS):
        sectors[s] = normal[i * SECTOR:(i + 1) * SECTOR]

    out = bytearray(header)
    for s in range(NB_SECT):
        out += sectors[s]

    originals = {'MiniA': mini_a, 'MiniB': mini_b,
                 'MiniC': mini_c, 'Normal': normal}
    return bytes(out), originals


if __name__ == '__main__':
    import sys
    data, _ = build()
    with open(sys.argv[1], 'wb') as f:
        f.write(data)
    print('wrote', sys.argv[1], len(data), 'bytes')
