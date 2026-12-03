#!/usr/bin/env python3
"""End-to-end CPIO inventory scenario for the investigation handover.

The script regenerates the deterministic fixture pair (uncompressed newc CPIO
and its gzip copy), runs :func:`dissect.util.cpio_inventory.run_investigation`
through both catalog entry points, opens the selected member, and writes the
manifest, the reviewer-delivered body bytes and a human-readable transcript
under ``evidence/``.

Run from the repository root or directly::

    .venv/bin/python cpio-inventory-demo/run_scenario.py
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dissect.util import cpio_inventory as inventory  # noqa: E402

DEMO_DIR = Path(__file__).resolve().parent
FIXTURE_DIR = DEMO_DIR / "fixtures"
EVIDENCE_DIR = DEMO_DIR / "evidence"

REVIEW_NAME = inventory.DEFAULT_REVIEW_NAME


def _range_text(range_dict: dict) -> str:
    return f"[{range_dict['start']}, {range_dict['end']}) ({range_dict['length']}B)"


def build_transcript(manifest: dict) -> list[str]:
    """Render the manifest into a step-by-step Chinese evidence transcript."""
    lines: list[str] = []
    add = lines.append

    add("CPIO 清点服务 · 取证场景运行记录")
    add("=" * 68)
    add(f"清单 schema: {manifest['schema_version']}")
    add(f"总体结论: {manifest['verdict']}")
    add("")

    add("步骤 0 · 夹具 (同一组 CPIO 字节的未压缩原件与 gzip 副本)")
    add("-" * 68)
    for member in manifest["fixture"]["members"]:
        add(
            f"  - {member['name']:<18} 角色={member['role']:<22} "
            f"正文={member['size']:>6}B 名称长度={member['name_length']}"
        )
    files = manifest["fixture"]["files"]
    add(
        f"  原件: {files['original']['path']} size={files['original']['size']} "
        f"sha256={files['original']['sha256'][:24]}..."
    )
    if "compressed" in files:
        compressed = files["compressed"]
        add(
            f"  副本: {compressed['path']} size={compressed['size']} "
            f"compression={compressed['compression']} sha256={compressed['sha256'][:24]}..."
        )
    add("")

    add("步骤 1 · 归档流区间 (成员头 / 文件名 / 填充 / 正文, 半开区间)")
    add("-" * 68)
    for member in manifest["stream_layout"]["members"]:
        tag = " [TRAILER]" if member["is_trailer"] else ""
        add(f"  {member['name']}{tag}")
        add(f"    成员头 header        : {_range_text(member['header'])} (newc 固定 110B)")
        add(
            f"    文件名 name(含NUL)   : {_range_text(member['name_field'])} "
            f"namesize={member['namesize']} NUL@{member['name_nul_offset']}"
        )
        add(f"    文件名填充 name_pad  : {_range_text(member['name_padding'])}")
        add(f"    正文 data           : {_range_text(member['data'])}")
        add(
            f"    正文填充 data_pad    : {_range_text(member['data_padding'])} "
            f"下一成员头@{member['next_header']}"
        )
    tail = manifest["stream_layout"]["archive_tail"]
    add(f"  归档尾部扇区填充       : {_range_text(tail['range'])} all_zero={tail['all_zero']}")
    add("")

    add("步骤 2 · 两个入口分别列目录")
    add("-" * 68)
    for copy_name, entries in manifest["catalog_listings"].items():
        for entry_name, payload in entries.items():
            names = [entry["name"] for entry in payload["catalog"]]
            add(f"  [{copy_name}] 入口 {entry_name}")
            add(f"      说明: {payload['description']}")
            add(f"      目录({len(names)}): {names}")
            for entry in payload["catalog"]:
                add(
                    f"        - {entry['name']:<18} size={entry['size']:>6} "
                    f"mode={entry['mode']:o} type={entry['type']} "
                    f"header@{entry['header_offset']} data@{entry['data_offset']}"
                )
    consistency = manifest["catalog_consistency"]
    add(f"  跨入口/跨副本目录一致性: all_match={consistency['all_match']}")
    add("")

    add(f"步骤 3 · 打开其中一项并记录复核员实际选读的正文: {REVIEW_NAME}")
    add("-" * 68)
    selection = manifest["reviewer_selection"]
    add(f"  正文区间: [{selection['body_start']}, {selection['body_start'] + selection['delivered_bytes']})")
    add(f"  复核员 read() 分块交付记录 ({len(selection['deliveries'])} 次):")
    for chunk in selection["deliveries"]:
        add(
            f"    #{chunk['index']} 请求={chunk['requested_chunk_size']} 实交={chunk['delivered']} "
            f"正文相对区间={chunk['body_range']} 归档绝对区间={chunk['archive_range']} "
            f"sha256={chunk['sha256'][:16]}..."
        )
    add(f"  交付总字节={selection['delivered_bytes']} sha256={selection['sha256']}")
    add(f"  与夹具正文一致: {selection['matches_fixture']}")
    compressed_selection = manifest.get("compressed_reviewer_selection")
    if compressed_selection is not None:
        add(
            f"  压缩副本同项打开: 交付={compressed_selection['delivered_bytes']}B "
            f"一致={compressed_selection['matches_fixture']} sha256={compressed_selection['sha256'][:24]}..."
        )
    add("")

    add("步骤 4 · 计数流核查与预读交付判定")
    add("-" * 68)
    original_ledger = manifest["io_ledger"]["original_catalog_and_review"]["phases"]
    for phase_name, phase_summary in original_ledger.items():
        add(
            f"  原件计数流 phase={phase_name:<8} read_calls={phase_summary['read_calls']} "
            f"read_bytes={phase_summary['read_bytes']} seek_calls={phase_summary['seek_calls']}"
        )
    preread_original = manifest["preread"]["original"]
    add(f"  列目录阶段碰到正文的事件数: {len(preread_original['body_touching_events'])}")
    for event in preread_original["body_touching_events"]:
        add(
            f"    seq={event['seq']} member={event['member']} 触碰区间={event['overlap_range']} "
            f"字节预览={event['preview_hex']} 交给复核员={event['handed_to_reviewer']}"
        )
    add(f"  列目录阶段计数到的正文字节: {preread_original['counter_body_bytes_during_catalog']}")
    add(
        f"  列目录阶段交给复核员的正文字节: "
        f"{preread_original['body_bytes_handed_to_reviewer_during_catalog']}"
    )
    add(f"  复核阶段计数流正文字节: {preread_original['review_phase_counter_body_bytes']}")
    add(f"  复核员实际收到正文字节: {preread_original['reviewer_delivered_body_bytes']}")
    add(f"  判定: {preread_original['statement']}")
    compressed_preread = manifest["preread"]["compressed"]["body_touching_events"]
    add(f"  压缩副本逻辑流同样的列目录预读事件: {len(compressed_preread)} 条 "
        f"(handed_to_reviewer 均为 False)")
    add("")

    add("步骤 5 · 压缩副本偏移与原件位置的对应关系")
    add("-" * 68)
    mapping = manifest["offset_mapping"]["compressed"]
    if mapping is not None:
        decompression = mapping["decompression"]
        add(
            f"  gzip 解压后 sha256={decompression['sha256_decompressed'][:24]}... "
            f"与原件一致={decompression['identity_confirmed']}"
        )
        add(f"  逻辑(解压流)偏移作为原件位置: {mapping['logical_offsets_as_original_positions']}")
        add(f"  .gz 物理偏移逐段反查原件: {mapping['physical_segment_reverse_mapping']}")
        add(f"  说明: {mapping['reason']}")
        probe = mapping["physical_probe"]
        add(
            f"  物理探针: 在 .gz 偏移 {probe['offset']} 读 {probe['length']}B -> "
            f"{probe['compressed_bytes_hex'][:32]}..."
        )
        add(
            f"  原件同偏移字节: {probe['original_bytes_hex'][:32]}... "
            f"一致={probe['matches_original_segment']}"
        )
        add(f"  探针结论: {probe['conclusion']}")
    add("")

    add("步骤 6 · 重新读到的字节核查")
    add("-" * 68)
    verification = manifest["verification"]
    add(f"  分段重读检查: 通过 {verification['checks_passed']} / 失败 {verification['checks_failed']}")
    for check in verification["segment_checks"]:
        if not check["ok"]:
            add(f"    [FAIL] {check['member']}/{check['segment']}: {check['detail']}")
    add(f"  尾部填充全零: {verification['archive_tail_all_zero']}")
    add("")
    add(f"最终判定: {'全部核查通过 (PASS)' if manifest['verdict'] == 'pass' else '存在失败 (FAIL)'}")
    add("证据文件: cpio-inventory-manifest.json, reviewer-selected-body.bin, run-transcript.txt")
    return lines


def main() -> int:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    bundle = inventory.build_fixture(FIXTURE_DIR)
    report = inventory.run_investigation(
        raw_path=bundle.raw_path,
        gz_path=bundle.gz_path,
        members=bundle.members,
        artifact_dir=EVIDENCE_DIR,
        review_name=REVIEW_NAME,
    )

    transcript = build_transcript(report.manifest)
    transcript_path = EVIDENCE_DIR / "run-transcript.txt"
    transcript_path.write_text("\n".join(transcript) + "\n", encoding="utf-8")

    print("\n".join(transcript))
    print(f"\n[written] {EVIDENCE_DIR / 'cpio-inventory-manifest.json'}")
    print(f"[written] {EVIDENCE_DIR / 'reviewer-selected-body.bin'}")
    print(f"[written] {transcript_path}")
    print(f"[fixture] {bundle.raw_path}")
    print(f"[fixture] {bundle.gz_path}")

    if not report.ok:
        print("[ERROR] verification failures:")
        for failure in report.failures:
            print(f"  - {failure}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
