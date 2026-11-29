"""Re-open every archive, capture member/stream evidence, and emit reports.

Outputs (under report/):
  evidence.json   - full machine-readable evidence
  evidence.md     - human comparison with content vs storage classification

The storage-only comparison repacks the mtime case with the COPY coder into a
temporary file (deleted afterwards), proving identical content can have a
different physical stream layout and different raw archive bytes.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from forensic_lib import PENDING, build_archive, collect_evidence  # noqa: E402
from py7zr.properties import FILTER_COPY  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ARCHIVES = os.path.normpath(os.path.join(HERE, "..", "archives"))
REPORT = os.path.normpath(os.path.join(HERE, "..", "report"))
TREES = os.path.normpath(os.path.join(HERE, "..", "build", "trees"))

CASES = [
    ("case_add.7z", "新增：v2 比 v1 多一个成员"),
    ("case_modify.7z", "改内容：同名同时间，成员字节变化"),
    ("case_mtime.7z", "只变时间：字节与哈希不变，仅 last-write 时间变化"),
]


def storage_demo() -> dict[str, object]:
    """Repack the mtime source tree with COPY to isolate storage differences."""
    tmpdir = tempfile.mkdtemp(prefix="7z-storage-")
    try:
        copy_path = os.path.join(tmpdir, "case_mtime_copy.7z")
        build_archive(
            copy_path,
            os.path.join(TREES, "mtime"),
            "case_mtime",
            filters=[{"id": FILTER_COPY}],
        )
        lzma = collect_evidence(os.path.join(ARCHIVES, "case_mtime.7z"))
        copy = collect_evidence(copy_path)
        return {
            "note": "同一源树、同样成员与内容；仅压缩/保存方式不同（LZMA2+BCJ vs COPY）",
            "lzma2_bcj": lzma,
            "copy": copy,
            "temporary_copy_archive_removed": True,
        }
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def main() -> None:
    os.makedirs(REPORT, exist_ok=True)
    evidence: dict[str, object] = {"tool": {}, "cases": {}, "storage_only_demo": storage_demo()}
    import py7zr
    evidence["tool"] = {"library": "py7zr", "version": py7zr.__version__,
                        "python": sys.version.split()[0], "cli_7z_present": False}

    for filename, summary in CASES:
        path = os.path.join(ARCHIVES, filename)
        evidence["cases"][filename] = {"summary": summary, "evidence": collect_evidence(path)}

    with open(os.path.join(REPORT, "evidence.json"), "w", encoding="utf-8") as handle:
        json.dump(evidence, handle, ensure_ascii=False, indent=2)

    write_markdown(evidence)
    print("wrote", os.path.join(REPORT, "evidence.json"))
    print("wrote", os.path.join(REPORT, "evidence.md"))


def _member_table(ev: dict[str, object]) -> list[str]:
    lines = [
        "| 成员 | 类型 | 大小(B) | 存储CRC32 | 回读CRC32 | 回读SHA256(前16) | last-write(UTC) | 成员压缩大小(B) |",
        "|---|---|---|---|---|---|---|---|",
    ]
    readback = ev["readback"]
    for member in ev["members"]:
        name = member["name"]
        rb = readback.get(name)
        crc = rb["crc32"] if rb else "—"
        sha = rb["sha256"][:16] if rb else "—"
        comp = member["compressed_size_bytes"]
        comp_text = PENDING if comp is None else str(comp)
        lines.append(
            f"| `{name}` | {member['kind']} | {member['uncompressed_size_bytes']} | "
            f"{member['stored_crc32'] or '—'} | {crc} | {sha} | "
            f"{member['last_write_time_utc'] or '—'} | {comp_text} |"
        )
    return lines


def write_markdown(evidence: dict[str, object]) -> None:
    out: list[str] = []
    tool = evidence["tool"]
    out.append("# 7z 归档改写证据报告\n")
    out.append("所有证据均在归档**关闭后重新打开**、按成员与流实际读回生成；不采用写入时的内存状态。\n")
    out.append(f"- 工具：`{tool['library']} {tool['version']}`（纯 Python），Python {tool['python']}；环境无 7z CLI。")
    out.append(f"- 字段在 7z 格式中不存在或未存储时，统一标注 `{PENDING}`。\n")

    for filename, payload in evidence["cases"].items():
        ev = payload["evidence"]
        c = ev["container"]
        out.append(f"## {filename} — {payload['summary']}\n")
        out.append("**容器/保存方式（重开后）**")
        out.append("")
        out.append(f"- 文件大小 {c['file_size_bytes']} B；原始归档 SHA256 `{c['raw_archive_sha256']}`")
        out.append(f"- 文件系统 inode `{c['filesystem_inode']}` / device `{c['filesystem_device']}`（本机当前值，仅作物理位置参考）")
        out.append(f"- 格式版本 {c['format_version']}；头部压缩存储 `{c['header_encoded_compressed']}`；"
                   f"solid `{c['solid']}`；folder 数 {c['folder_count']}；pack 流数 {c['pack_stream_count']}")
        out.append(f"- pack 流大小 {c['pack_stream_sizes_bytes']} B；packpos {c['pack_stream_packpos']}；"
                   f"数据起始文件偏移 {c['pack_data_start_file_offset']} B")
        out.append(f"- next-header 偏移 {c['next_header_offset_bytes']} B / 大小 {c['next_header_size_bytes']} B / "
                   f"CRC {c['next_header_crc32']}")
        for folder in c["folders"]:
            out.append(f"  - folder {folder['index']}: 编码器 {', '.join(folder['coders'])}；"
                       f"子流数 {folder['substream_count']}；unpack 尺寸 {folder['unpack_sizes']}；"
                       f"folder CRC {'定义 ' + folder['folder_crc32'] if folder['folder_crc_defined'] else '未定义'}")
        out.append(f"- pack 流 CRC：{'无（' + PENDING + '，故 test()=None）' if not c['pack_stream_crcs'] else c['pack_stream_crcs']}")
        out.append(f"- 完整性：`test()={ev['integrity']['test_packed_stream_crc']}`，"
                   f"`testzip()={ev['integrity']['testzip_bad_member']}`（None 表示全部成员 CRC 通过）")
        out.append("")
        out.append("**成员（重开后）**")
        out.append("")
        out.extend(_member_table(ev))
        out.append("")

    demo = evidence["storage_only_demo"]
    lz = demo["lzma2_bcj"]["container"]
    cp = demo["copy"]["container"]
    out.append("## 保存方式对照（内容不变，仅物理存储改变）\n")
    out.append(demo["note"] + "。COPY 临时归档生成后即删除，不计入保留的三份归档。\n")
    out.append("| 维度 | LZMA2+BCJ 归档 | COPY 归档 |")
    out.append("|---|---|---|")
    out.append(f"| 原始归档 SHA256 | `{lz['raw_archive_sha256']}` | `{cp['raw_archive_sha256']}` |")
    out.append(f"| 文件大小(B) | {lz['file_size_bytes']} | {cp['file_size_bytes']} |")
    out.append(f"| 编码器 | {', '.join(f['coders'][0] for f in lz['folders'])} | {', '.join(f['coders'][0] for f in cp['folders'])} |")
    out.append(f"| pack 流大小(B) | {lz['pack_stream_sizes_bytes']} | {cp['pack_stream_sizes_bytes']} |")
    out.append(f"| 数据起始偏移(B) | {lz['pack_data_start_file_offset']} | {cp['pack_data_start_file_offset']} |")
    out.append(f"| next-header 偏移(B) | {lz['next_header_offset_bytes']} | {cp['next_header_offset_bytes']} |")
    out.append("")
    out.append("成员回读指纹（两份完全一致，证明差异仅在保存方式而非内容）：\n")
    out.append("| 成员 | LZMA 回读 SHA256 | COPY 回读 SHA256 | 一致 |")
    out.append("|---|---|---|---|")
    for name in sorted(demo["lzma2_bcj"]["readback"]):
        a = demo["lzma2_bcj"]["readback"][name]["sha256"]
        b = demo["copy"]["readback"][name]["sha256"]
        out.append(f"| `{name}` | `{a[:24]}` | `{b[:24]}` | {'是' if a == b else '否'} |")
    out.append("")

    out.append("## 差异归类结论\n")
    out.append("- **内容差异（content）**：由回读字节的 SHA256/CRC32 与成员集合判定。")
    out.append("  - `case_add.7z`：v2 新增成员 `v2/added.txt`，v1 不存在 → 成员集合差异（新增内容）。")
    out.append("  - `case_modify.7z`：`note.txt` 在 v1/v2 同名同时间，但回读 CRC32/SHA256 不同 → 纯内容差异。")
    out.append("- **保存方式差异（storage）**：成员名、回读哈希一致，但编码器、pack 流尺寸/偏移、next-header 偏移或原始归档 SHA256 不同。")
    out.append("  - 见上节 LZMA2+BCJ vs COPY 对照；文件名/时间可完全相同而物理存储不同。")
    out.append("- **仅时间差异（metadata）**：`case_mtime.7z` 中 `note.txt` 回读 CRC32/SHA256 完全一致，仅 last-write 时间变化；")
    out.append("  时间存储在头部 FilesInfo，故原始归档 SHA256 改变，但成员内容未变。")
    out.append(f"- **字段不足 / 待确认**：7z 仅保留 last-write 时间，creation/access 时间为 `{PENDING}`；"
               f"solid 块内非首成员不单独记录压缩尺寸，对应成员压缩大小为 `{PENDING}`；pack 流未存 CRC 时 `test()` 为 None。")
    out.append("- **物理存储位置**：归档内可证据化的是字节偏移（pack 数据起始、next-header 偏移）；"
               "文件系统 inode/device 随本机与复制而变，仅作参考，不作为归档内部同一性判据。")

    with open(os.path.join(REPORT, "evidence.md"), "w", encoding="utf-8") as handle:
        handle.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
