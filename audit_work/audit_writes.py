"""
audit_writes.py — OLE 同长写入可复验审计

调查组保留 OLE 原件, 仅在派生审阅副本上做“固定长度标识”写入
(olefile.write_stream 强制等长替换)。本脚本对同一原件派生两个副本,
分别做两次同长写入, 重开后核对实际内容、可解释的字节差异和原件摘要。

检查分三层:
  1) 普通流 (FAT 链, >= cutoff): write_sect 按 FAT 扇区链逐扇区覆盖。
  2) 迷你流 (MiniFAT, < cutoff): _write_mini_stream 经根 ministream
     容器的物理偏移覆盖 64B 迷你扇区(末扇区补零到 64B)。
  3) 目录记录 (128B/条目): write_stream 不改目录; 用独立原始字节对照
     确认目录扇区、FAT、MiniFAT、头部是否保持。

输出: 每条流重开后内容、写入前后的物理字节差异区间、未授权区域是否零差异、
原件 SHA-256。多个小流共享 ministream 时, 重点验证邻居流零变化。
"""
import copy
import hashlib
import io
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
import olefile  # noqa: E402

MARK_A = b'A'        # 第一次同长写入的固定标识字节
MARK_B = b'B'        # 第二次同长写入的固定标识字节


def sha(data):
    return hashlib.sha256(data).hexdigest()


def diff_ranges(before, after):
    """返回 (差异偏移列表, 连续区间[(start,end_exclusive),...])。"""
    assert len(before) == len(after)
    offs = [i for i in range(len(before)) if before[i] != after[i]]
    ranges = []
    for i in offs:
        if ranges and i == ranges[-1][1]:
            ranges[-1] = (ranges[-1][0], i + 1)
        else:
            ranges.append((i, i + 1))
    return offs, ranges


def norm(path):
    """统一路径为元组, 便于做字典键与比较。"""
    if isinstance(path, str):
        return tuple(path.split('/'))
    return tuple(path)


def physical_layout(ole, path):
    """返回该流在磁盘文件上的物理字节区间列表 (绝对文件偏移)。"""
    entry = ole.direntries[ole._find(list(norm(path)))]
    entry.build_sect_chain(ole)
    spans = []
    if entry.is_minifat:
        block = ole.sector_size // ole.mini_sector_size  # 8
        root = ole.root
        root.build_sect_chain(ole)
        for idx, msect in enumerate(entry.sect_chain):
            base, rem = divmod(msect, block)
            fp_pos = (root.sect_chain[base] + 1) * ole.sector_size \
                + rem * ole.mini_sector_size
            spans.append((fp_pos, fp_pos + ole.mini_sector_size))
    else:
        sect = entry.isectStart
        chain = []
        while sect != olefile.ENDOFCHAIN:
            chain.append(sect)
            sect = ole.fat[sect]
        for s in chain:
            fp_pos = (s + 1) * ole.sector_size
            spans.append((fp_pos, fp_pos + ole.sector_size))
    return entry, spans


def run_case(original_bytes, case_name, targets):
    """targets: {stream_path: 标识字节}; 对原件派生副本做一次同长写入。"""
    targets = {norm(k): v for k, v in targets.items()}
    print('=' * 78)
    print(f'案例 {case_name}  原件 SHA-256 = {sha(original_bytes)}')
    print(f'           原件大小 = {len(original_bytes)} 字节')
    before = bytearray(original_bytes)
    # 持有同一个 BytesIO 句柄: write_stream 的写入落在它内部缓冲,
    # 关闭后用 getvalue() 取回, 避免 bytearray 被复制导致写不回。
    bio = io.BytesIO(original_bytes)
    ole = olefile.OleFileIO(bio, write_mode=True)

    # 记录每条目标流的元数据与物理布局(写入前快照)
    meta = {}
    for path in targets:
        entry, spans = physical_layout(ole, path)
        meta[path] = dict(size=entry.size, is_minifat=entry.is_minifat,
                          start=entry.isectStart, spans=spans,
                          chain=list(entry.sect_chain))

    # 执行等长写入
    for path, mark in targets.items():
        size = meta[path]['size']
        ole.write_stream(list(path), mark * size)
    ole.close()
    after = bio.getvalue()

    offs, ranges = diff_ranges(before, after)
    changed = set(offs)

    # 授权写入区间 = 所有目标流物理 span 的并集
    authorized = set()
    for m in meta.values():
        for a, b in m['spans']:
            authorized.update(range(a, b))

    unauthorized = changed - authorized
    untouched_authorized = authorized - changed

    print('\n-- 目录/结构对照(独立原始字节, 不依赖 write_stream) --')
    # 头部 512B + 所有目录扇区 + FAT + MiniFAT 是否变化
    ole2 = olefile.OleFileIO(io.BytesIO(after))
    header_offs = [i for i in range(512) if before[i] != after[i]]
    print(f'  头部(0..511) 变化字节数            : {len(header_offs)}')

    def sect_span(s):
        return range((s + 1) * ole2.sector_size, (s + 2) * ole2.sector_size)

    fat_sects = [i for i, v in enumerate(ole2.fat)
                 if v == olefile.FATSECT]
    fat_delta = sum(1 for i in set().union(*(set(sect_span(s)) for s in fat_sects))
                    if before[i] != after[i])
    print(f'  FAT 扇区 {fat_sects} 变化字节数        : {fat_delta}')
    mini_n = ole2.num_mini_fat_sectors
    mf_start = ole2.first_mini_fat_sector
    mf_chain = []
    s = mf_start
    for _ in range(mini_n):
        mf_chain.append(s)
        s = ole2.fat[s]
    mf_delta = sum(1 for i in set().union(*(set(sect_span(s)) for s in mf_chain))
                   if before[i] != after[i])
    print(f'  MiniFAT 扇区 {mf_chain} 变化字节数    : {mf_delta}')

    # 目录扇区链
    dir_chain, s = [], ole2.first_dir_sector
    while s != olefile.ENDOFCHAIN:
        dir_chain.append(s)
        s = ole2.fat[s]
    dir_delta = sum(1 for i in set().union(*(set(sect_span(s)) for s in dir_chain))
                    if before[i] != after[i])
    print(f'  目录扇区 {dir_chain} 变化字节数       : {dir_delta}')

    print('\n-- 目标流(现有 write_stream 入口可确认) --')
    for path, m in meta.items():
        kind = '迷你流' if m['is_minifat'] else '普通流'
        print(f'  {"/".join(path)!r} [{kind}] size={m["size"]} '
              f'start={m["start"]} 链={m["chain"]}')
        for a, b in m['spans']:
            print(f'      物理 span [{a}..{b})  其中变化字节='
                  f'{len(changed & set(range(a, b)))}')

    print('\n-- 重开后实际内容核对 --')
    for path, mark in targets.items():
        reopened = ole2.openstream(list(path)).read()
        expect = mark * meta[path]['size']
        print(f'  {"/".join(path)!r}: 重开内容 == 标识*长度 ? '
              f'{reopened == expect}  (len={len(reopened)})')

    print('\n-- 共享 ministream 的邻居流隔离检查 --')
    all_streams = [norm(p) for p in ole2.listdir()]
    for path in all_streams:
        pname = '/'.join(path)
        e, spans = physical_layout(ole2, path)
        region = set()
        for a, b in spans:
            region.update(range(a, b))
        n_change = len(changed & region)
        tag = '目标' if path in targets else '邻居'
        print(f'  [{tag}] {pname!r} size={e.size} 迷你={e.is_minifat} '
              f'物理变化字节={n_change}')

    print('\n-- 结论计数 --')
    print(f'  全文件变化字节总数            : {len(changed)}')
    print(f'  授权区间并集大小(含扇区补齐)  : {len(authorized)}')
    print(f'  授权区之外的变化字节(应为 0)  : {len(unauthorized)}')
    print(f'  授权区内未改动字节(补齐/原值) : {len(untouched_authorized)}')
    if ranges:
        print(f'  变化连续区间(绝对偏移)        : {ranges}')

    # 可解释性: 标识字节与原件内容相同的位置不会产生差异(写了但字节不变)。
    print('\n-- 标识碰撞对账(写入但字节不变的原因) --')
    ole3 = olefile.OleFileIO(io.BytesIO(before))
    for path, mark in targets.items():
        orig = ole3.openstream(list(path)).read()
        collisions = sum(1 for b in orig if b == mark[0])
        logical_written = meta[path]['size']
        actual_diff_in_stream = 0
        for a, b_ in meta[path]['spans']:
            actual_diff_in_stream += len(changed & set(range(a, b_)))
        print(f'  {"/".join(path)!r}: 逻辑写入 {logical_written}B, '
              f'其中 {collisions}B 原值已==0x{mark[0]:02X}(碰撞), '
              f'预期差异={logical_written - collisions}, 实测差异='
              f'{actual_diff_in_stream}')
    ole3.close()
    ole2.close()

    # 第二次同长写入用的对照: 返回改后字节, 便于再覆盖
    return after


def main():
    outdir = os.environ.get('AUDIT_OUT', os.path.join(
        os.path.dirname(__file__), 'out'))
    os.makedirs(outdir, exist_ok=True)

    # 案例 1: 仓库自带正常文档(1 迷你 + 4 普通流)
    doc = os.path.join(os.path.dirname(__file__), '..',
                       'tests', 'images', 'test-ole-file.doc')
    with open(doc, 'rb') as f:
        sample = f.read()

    # 两次同长写入: 第一次改迷你流, 第二次改一个普通 FAT 流
    after1 = run_case(sample, '1A 样本-迷你流写入',
                      {('\x01CompObj',): MARK_A})
    run_case(after1, '1B 样本-普通流写入(基于1A副本)',
             {('WordDocument',): MARK_B})

    # 案例 2: 等价正常文档, 三个小流共享同一 ministream
    from make_cfb import build
    multi, _ = build()
    m1 = run_case(multi, '2A 多迷你流-写 MiniA(隔离验证)',
                  {('MiniA',): MARK_A})
    run_case(m1, '2B 多迷你流-再写普通流 Normal',
             {('Normal',): MARK_B})

    # 原件落盘 + 摘要, 证明原件未被触碰
    with open(os.path.join(outdir, 'ORIG_sample.doc'), 'wb') as f:
        f.write(sample)
    with open(os.path.join(outdir, 'ORIG_multimini.doc'), 'wb') as f:
        f.write(multi)
    print('\n' + '#' * 78)
    print('原件摘要(调查组保留, 全程只读):')
    print('  test-ole-file.doc SHA-256 =', sha(sample))
    print('  multimini.doc      SHA-256 =', sha(multi))


if __name__ == '__main__':
    main()
