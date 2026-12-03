"""End-to-end acceptance scenario for bookmark-backed EVT/EVTX recovery.

This script is the executable form of the task's acceptance evidence. It builds tiny
local samples (the shipped five-record EVT/EVTX fixtures plus a ring-wrapped EVT and a
two-chunk EVTX derived from them), then runs the prescribed story:

1. Stop *after page 2 is parsed and received but before the business confirms it*.
   Reopen with the on-disk bookmark and check the records actually re-sent, the
   duplicate range the business observes, and the new bookmark.
2. Stop once more *after page 2 is confirmed*. Reopen and check that only the following
   page is sent and there is no duplicate range.
3. Repeat the two-stop story for EVTX (same unified entry point).
4. Park a bookmark on either side of the EVT ring interval and exactly between two
   EVTX blocks; verify resume from each physical position.
5. Replace the source archive in place (and point the old bookmark at another archive
   that reuses record numbers); verify an explicit source-mismatch error and an
   independent start with a fresh bookmark.
6. Verify ordinary bookmark-less continuous iteration keeps parser order, and that the
   background prefetcher parses page 2 while page 1 is still being delivered.

Run from the repository root:

    .venv/bin/python examples/recovery_bookmark_demo.py
    .venv/bin/python examples/recovery_bookmark_demo.py --workdir /tmp/recovery-demo

The script exits non-zero if any check fails. All state (bookmark JSON, samples) is
kept under the work directory so the artifacts can be inspected afterwards.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import threading
import traceback
from pathlib import Path
from typing import TYPE_CHECKING

# Allow direct execution (`python examples/recovery_bookmark_demo.py`) from a checkout.
_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from dissect.eventlog import (  # noqa: E402
    Bookmark,
    BookmarkSourceMismatch,
    BookmarkStore,
    Cursor,
    ImportHooks,
    InMemoryBusinessDB,
    LogImporter,
)
from examples.recovery_samples import prepare_demo_samples  # noqa: E402

if TYPE_CHECKING:
    from typing import Any

    from examples.recovery_samples import DemoSamples

DEFAULT_WORKDIR = _REPO_ROOT / ".recovery-demo"


class CheckFailure(RuntimeError):
    pass


def section(title: str) -> None:
    print("\n" + "=" * 84)
    print(title)
    print("=" * 84)


def check(condition: bool, label: str, detail: str = "") -> None:
    marker = "PASS" if condition else "FAIL"
    line = f"  [{marker}] {label}"
    if detail:
        line += f" | {detail}"
    print(line)
    if not condition:
        raise CheckFailure(label)


def load_bookmark(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def two_stop_track(
    *,
    label: str,
    source: Path,
    workdir: Path,
    page_size: int = 2,
) -> dict[str, Any]:
    """Run the two prescribed stops and their reopen checks for one source format."""
    section(f"场景 · {label}：第二页已解析未确认 → 重开重放；确认第二页 → 重开续跑")
    workdir.mkdir(parents=True, exist_ok=True)

    # --- Track A: stop after page 2 received, before confirmation -----------------
    bookmark_a = workdir / "bookmark-page2-unconfirmed.json"
    db_a = InMemoryBusinessDB()

    def stop_after_page2_received(batch: Any) -> bool:
        return batch.sequence == 2

    first_a = LogImporter(source, page_size=page_size, bookmark_path=bookmark_a).run(
        db_a, ImportHooks(on_page_received=stop_after_page2_received)
    )
    bm_a = load_bookmark(bookmark_a)
    page1_end = first_a.batches[0].end_cursor
    checkpoint_a = workdir / "checkpoint-A-page2-parsed-unconfirmed.json"
    shutil.copyfile(bookmark_a, checkpoint_a)

    print(f"  第一次运行停止点: {first_a.stop_stage}; 本次实际送出记录编号: {first_a.sent_numbers}")
    print(
        f"  书签(磁盘) 已确认批次: seq={bm_a['confirmed']['sequence']} "
        f"batch_ids={len(bm_a['confirmed']['batch_ids'])} 游标={bm_a['confirmed']['cursor']}"
    )
    print(
        f"  书签(磁盘) 已解析位置: seq={bm_a['parsed']['sequence']} "
        f"records={bm_a['parsed']['records']} 游标={bm_a['parsed']['cursor']}"
    )
    print(
        f"  业务库已收到编号: {db_a.received_numbers}; 已确认批次: "
        f"{sorted(batch_id.split(':')[-1] for batch_id in db_a.confirmed_batch_ids)}"
    )

    check(first_a.stopped and first_a.stop_stage == "after_receive", "A1 停止在第二页送达后、确认前")
    check(first_a.sent_numbers == [1, 2, 3, 4], "A2 首次实际送出第 1-4 条（两页）", str(first_a.sent_numbers))
    check(bm_a["confirmed"]["sequence"] == 1, "A3 书签只确认到第一页", str(bm_a["confirmed"]["sequence"]))
    check(
        bm_a["confirmed"]["cursor"] == page1_end.to_dict(),
        "A4 已确认游标 = 第一页末尾的物理边界",
        f"bookmark={bm_a['confirmed']['cursor']} runtime={page1_end.to_dict()}",
    )
    check(
        bm_a["parsed"]["sequence"] >= 2,
        "A5 已解析位置独立记录且至少到第二页",
        f"parsed seq={bm_a['parsed']['sequence']}",
    )
    check(len(db_a.confirmed_batch_ids) == 1, "A6 业务只确认了第一页批次")
    check(db_a.received_numbers == [1, 2, 3, 4], "A7 业务实际收到第 1-4 条")

    # Reopen A: a brand-new importer loads the bookmark from disk; the business DB is
    # the same external system and already holds the first run's records.
    reopen_a = LogImporter(source, page_size=page_size, bookmark_path=bookmark_a).run(db_a)
    bm_a2 = load_bookmark(bookmark_a)
    print(f"  重开 A 实际重送记录编号: {reopen_a.sent_numbers}")
    print(f"  业务累计收到编号: {db_a.received_numbers}")
    print(f"  业务检出的重复编号范围: {db_a.duplicate_numbers}")
    print(
        f"  新书签: confirmed seq={bm_a2['confirmed']['sequence']} "
        f"records={bm_a2['confirmed']['records']} completed={bm_a2['completed']} "
        f"cursor={bm_a2['confirmed']['cursor']}"
    )

    check(reopen_a.completed and not reopen_a.stopped, "A8 重开后从已确认位置续跑到源末尾")
    check(
        reopen_a.sent_numbers == [3, 4, 5],
        "A9 重开实际送出第 3-5 条（重放第二页 + 第三页）",
        str(reopen_a.sent_numbers),
    )
    check(db_a.duplicate_numbers == [3, 4], "A10 业务收到的重复范围恰好是第二页 [3,4]", str(db_a.duplicate_numbers))
    check(
        db_a.received_numbers == [1, 2, 3, 4, 3, 4, 5], "A11 业务接收序列体现一次完整重放", str(db_a.received_numbers)
    )
    check(bm_a2["confirmed"]["sequence"] == 3 and bm_a2["completed"] is True, "A12 新书签确认到全部三页并标记完成")
    check(
        bm_a2["confirmed"]["cursor"] == reopen_a.batches[-1].end_cursor.to_dict(),
        "A13 新书签游标 = 最后一页末尾的源尾物理边界",
        f"bookmark={bm_a2['confirmed']['cursor']} final={reopen_a.batches[-1].end_cursor.to_dict()}",
    )

    # --- Track B: stop after page 2 is confirmed ---------------------------------
    bookmark_b = workdir / "bookmark-page2-confirmed.json"
    db_b = InMemoryBusinessDB()
    first_b = LogImporter(source, page_size=page_size, bookmark_path=bookmark_b).run(
        db_b, ImportHooks(on_page_confirmed=lambda batch: batch.sequence == 2)
    )
    bm_b = load_bookmark(bookmark_b)
    checkpoint_b = workdir / "checkpoint-B-page2-confirmed.json"
    shutil.copyfile(bookmark_b, checkpoint_b)
    print(f"\n  第二次运行停止点: {first_b.stop_stage}; 本次实际送出记录编号: {first_b.sent_numbers}")
    print(f"  书签(磁盘) 已确认批次: seq={bm_b['confirmed']['sequence']} 游标={bm_b['confirmed']['cursor']}")
    print(f"  业务已确认批次: {sorted(batch_id.split(':')[-1] for batch_id in db_b.confirmed_batch_ids)}")

    check(first_b.stopped and first_b.stop_stage == "after_confirm", "B1 在第二页确认后停止")
    check(first_b.sent_numbers == [1, 2, 3, 4], "B2 确认前两页共送出第 1-4 条")
    check(bm_b["confirmed"]["sequence"] == 2, "B3 书签已确认到第二页", str(bm_b["confirmed"]["sequence"]))
    check(len(db_b.confirmed_batch_ids) == 2, "B4 业务确认了第一、二页两个批次")
    check(
        bm_b["confirmed"]["cursor"] == first_b.batches[1].end_cursor.to_dict(),
        "B5 已确认游标 = 第二页末尾边界（下一条记录起点）",
        f"bookmark={bm_b['confirmed']['cursor']} runtime={first_b.batches[1].end_cursor.to_dict()}",
    )

    reopen_b = LogImporter(source, page_size=page_size, bookmark_path=bookmark_b).run(db_b)
    bm_b2 = load_bookmark(bookmark_b)
    print(f"  重开 B 实际送出记录编号: {reopen_b.sent_numbers}")
    print(f"  业务检出的重复编号范围: {db_b.duplicate_numbers}")
    print(f"  新书签: confirmed seq={bm_b2['confirmed']['sequence']} completed={bm_b2['completed']}")

    check(reopen_b.completed, "B6 重开后续跑完成")
    check(reopen_b.sent_numbers == [5], "B7 已确认第二页不重放，只送出第三页第 5 条", str(reopen_b.sent_numbers))
    check(db_b.duplicate_numbers == [], "B8 业务没有收到任何重复范围", str(db_b.duplicate_numbers))
    check(bm_b2["confirmed"]["sequence"] == 3 and bm_b2["completed"] is True, "B9 新书签确认全部完成")

    return {"track_a_duplicates": db_a.duplicate_numbers, "track_b_duplicates": db_b.duplicate_numbers}


def ring_side_checks(samples: DemoSamples, workdir: Path) -> None:
    section("场景 · EVT 环形区间两侧的恢复书签")
    from dissect.eventlog.evt.evt import Evt  # local import keeps the demo's public API front stage

    ring = samples.evt_ring
    with ring.path.open("rb") as fh:
        full_numbers = [ref.record.RecordNumber for ref in Evt(fh).iter_refs()]
    check(full_numbers == [1, 2, 3, 4, 5], "R0 构造的环形样本仍被标准 EVT 读取器按序解析", str(full_numbers))
    print(
        f"  环形布局: 文件大小={ring.file_size} 高侧起点={ring.high_start} "
        f"低侧 EOF 偏移={ring.eof_offset} 环绕归一化偏移={ring.wrap_boundary_offset}"
    )

    # High side: confirm page 1 ([1,2], both records in the high tail).
    high_bm = workdir / "ring-bookmark-high-side.json"
    high_db = InMemoryBusinessDB()
    run_high = LogImporter(ring.path, page_size=2, bookmark_path=high_bm).run(
        high_db, ImportHooks(on_page_confirmed=lambda batch: batch.sequence == 1)
    )
    bm_high = load_bookmark(high_bm)
    high_offset = bm_high["confirmed"]["cursor"]["offset"]
    print(f"  高侧书签游标: offset={high_offset}（高段范围 [{ring.high_start}, {ring.file_size})）")
    check(run_high.sent_numbers == [1, 2], "R1 第一页为高侧记录 [1,2]")
    check(ring.high_start <= high_offset < ring.file_size, "R2 书签停在环形区间高侧", str(high_offset))

    reopen_high = LogImporter(ring.path, page_size=2, bookmark_path=high_bm).run(high_db)
    print(f"  高侧重开送出: {reopen_high.sent_numbers}（第三页跨环绕点后接低侧记录）")
    check(reopen_high.sent_numbers == [3, 4, 5], "R3 从高侧游标恢复，按环序送出 [3,4,5]", str(reopen_high.sent_numbers))
    check(high_db.duplicate_numbers == [], "R4 高侧恢复无重复（第一页已确认）")

    # Low side: confirm page 2 ([3,4], page end is after low-side record 4).
    low_bm = workdir / "ring-bookmark-low-side.json"
    low_db = InMemoryBusinessDB()
    LogImporter(ring.path, page_size=2, bookmark_path=low_bm).run(
        low_db, ImportHooks(on_page_confirmed=lambda batch: batch.sequence == 2)
    )
    bm_low = load_bookmark(low_bm)
    low_offset = bm_low["confirmed"]["cursor"]["offset"]
    print(f"  低侧书签游标: offset={low_offset}（低段位于 {ring.post_header_offset}..{ring.eof_offset}）")
    check(low_offset < ring.high_start, "R5 第二页确认游标停在环形区间低侧", str(low_offset))
    reopen_low = LogImporter(ring.path, page_size=2, bookmark_path=low_bm).run(low_db)
    print(f"  低侧重开送出: {reopen_low.sent_numbers}")
    check(reopen_low.sent_numbers == [5], "R6 从低侧游标恢复只送出最后的第 5 条", str(reopen_low.sent_numbers))

    # Explicit cursor exactly at the wrap normalization point (post-header, low side).
    with ring.path.open("rb") as fh:
        at_wrap = [ref.record.RecordNumber for ref in Evt(fh).iter_refs(ring.wrap_boundary_offset)]
    check(at_wrap == [4, 5], "R7 游标恰好落在环绕点（post-header）时恢复 [4,5]", str(at_wrap))


def evtx_block_boundary_checks(samples: DemoSamples, workdir: Path) -> None:
    section("场景 · EVTX 两个块之间的恢复书签")
    from dissect.eventlog.evtx.evtx import Evtx

    layout = samples.evtx_two_chunk
    with layout.path.open("rb") as fh:
        refs = list(Evtx(fh).iter_refs())
    check(
        [(ref.record.get("EventRecordID"), ref.chunk_index) for ref in refs]
        == [(1, 0), (2, 0), (3, 0), (4, 0), (5, 0), (1, 1), (2, 1), (3, 1), (4, 1), (5, 1)],
        "E0 构造的两块 EVTX 被按块顺序解析为 10 条",
    )
    print(
        f"  块边界绝对偏移: {layout.between_chunks_offset:#x} "
        f"(chunk0 @ {layout.first_chunk_offset:#x}, chunk1 @ {layout.second_chunk_offset:#x})"
    )

    # A bookmark parked exactly between the two blocks.
    boundary_bm = workdir / "evtx-bookmark-between-blocks.json"
    identity = LogImporter(layout.path, page_size=5).source_identity
    boundary_bookmark = Bookmark(
        source=identity,
        page_size=5,
        created_at="demo",
        updated_at="demo",
        confirmed_sequence=1,
        confirmed_batch_ids=[f"{identity.source_id}:page-000001"],
        confirmed_cursor=Cursor("evtx", layout.between_chunks_offset, chunk_index=1),
        confirmed_records=5,
    )
    BookmarkStore(boundary_bm).save(boundary_bookmark)

    db = InMemoryBusinessDB()
    result = LogImporter(layout.path, page_size=5, bookmark_path=boundary_bm).run(db)
    first_batch = result.batches[0]
    print(f"  块间书签重开送出编号: {result.sent_numbers}")
    print(
        f"  恢复首页: sequence={first_batch.sequence} chunk_index={first_batch.start_cursor.chunk_index} "
        f"起点偏移={first_batch.start_cursor.offset:#x}"
    )
    check(result.sent_numbers == [1, 2, 3, 4, 5], "E1 块间游标恢复出第二块的 5 条记录", str(result.sent_numbers))
    check(first_batch.start_cursor.chunk_index == 1, "E2 恢复首页属于第二个 EVTX 块")
    check(
        first_batch.start_cursor.offset == layout.second_chunk_offset + 0x200,
        "E3 恢复起点是第二块内首条记录边界",
        hex(first_batch.start_cursor.offset),
    )

    # Mid-chunk cursor replays the chunk (template rebuild) and skips to the boundary.
    # Use the single-chunk shipped sample so the suffix ends at that chunk's EOF.
    with samples.evtx_small.open("rb") as fh:
        mid = [ref.record.get("EventRecordID") for ref in Evtx(fh).iter_refs(0x1850)]
    check(mid == [2, 3, 4, 5], "E4 块内记录边界游标(0x1850)恢复为 [2,3,4,5]", str(mid))


def source_generation_checks(samples: DemoSamples, workdir: Path, track_a_evt_bookmark: Path) -> None:
    section("场景 · 源档案换代 / 同编号异档案：书签必须明确不可恢复")
    replace_bm = workdir / "replace-in-place-bookmark.json"
    db = InMemoryBusinessDB()
    LogImporter(samples.evt_current, page_size=2, bookmark_path=replace_bm).run(db)
    original = load_bookmark(replace_bm)
    original_sha = original["source"]["sha256"]
    original_path = original["source"]["path"]
    print(f"  第一代档案: {Path(original_path).name} size={original['source']['size']} " f"sha256={original_sha[:16]}")

    # Replace the file at the same path with a different archive that reuses numbers 1..5.
    shutil.copyfile(samples.evt_same_numbers, samples.evt_current)
    new_identity = LogImporter(samples.evt_current, page_size=2).source_identity
    print(f"  换代档案(同路径): size={new_identity.size} sha256={new_identity.sha256[:16]}")

    mismatch: BookmarkSourceMismatch | None = None
    try:
        LogImporter(samples.evt_current, page_size=2, bookmark_path=replace_bm)
    except BookmarkSourceMismatch as exc:
        mismatch = exc
    check(mismatch is not None, "S1 同路径源文件换代后打开旧书签抛出 BookmarkSourceMismatch")
    if mismatch is not None:
        print(f"  明确错误: {str(mismatch)[:220]}...")
        check("sha256 differs" in str(mismatch) and "size" in str(mismatch), "S2 错误信息列出尺寸/内容指纹差异")

    untouched = load_bookmark(replace_bm)
    check(untouched["source"]["sha256"] == original_sha, "S3 校验失败没有覆盖旧书签")

    # The same record numbers in a distinct archive cannot inherit the track-A bookmark.
    mismatch_other: BookmarkSourceMismatch | None = None
    try:
        LogImporter(samples.evt_same_numbers, page_size=2, bookmark_path=track_a_evt_bookmark)
    except BookmarkSourceMismatch as exc:
        mismatch_other = exc
    check(mismatch_other is not None, "S4 记录编号相同的另一份档案不能沿用场景 A 的书签")
    if mismatch_other is not None:
        print(f"  跨档案拒绝: {str(mismatch_other).split('.')[0]}")

    # A fresh bookmark for the replacement archive starts independently from record 1.
    fresh_bm = workdir / "independent-bookmark-for-replacement.json"
    fresh_db = InMemoryBusinessDB()
    fresh_run = LogImporter(samples.evt_current, page_size=2, bookmark_path=fresh_bm).run(fresh_db)
    fresh_bm_doc = load_bookmark(fresh_bm)
    print(f"  换代档案用新书签独立开始，送出: {fresh_run.sent_numbers}")
    print(f"  新书签 source_id 指纹: sha256={fresh_bm_doc['source']['sha256'][:16]}")
    check(
        fresh_run.sent_numbers == [1, 2, 3, 4, 5], "S5 新档案以自己的书签从第 1 条独立开始", str(fresh_run.sent_numbers)
    )
    check(fresh_bm_doc["source"]["sha256"] != original_sha, "S6 两份档案的源身份不同")
    check(fresh_db.duplicate_numbers == [], "S7 独立开始的导入没有跨档案重复")


def order_and_prefetch_checks(samples: DemoSamples) -> None:
    section("场景 · 无书签连续迭代保持原顺序；后台预读下一页")
    from dissect.eventlog import Evt, Evtx

    evt_direct = [record.RecordNumber for record in Evt(samples.evt_small.open("rb"))]
    evt_unified = [record.number for record in LogImporter(samples.evt_small, page_size=2).iter_records()]
    check(
        evt_unified == evt_direct == [1, 2, 3, 4, 5],
        "O1 EVT 统一入口无书签顺序与原解析器一致",
        f"direct={evt_direct} unified={evt_unified}",
    )

    with samples.evtx_small.open("rb") as fh:
        evtx_direct = [record.get("EventRecordID") for record in Evtx(fh)]
    evtx_unified = [record.number for record in LogImporter(samples.evtx_small, page_size=2).iter_records()]
    check(
        [int(value) for value in evtx_unified] == [int(value) for value in evtx_direct] == [1, 2, 3, 4, 5],
        "O2 EVTX 统一入口无书签顺序与原解析器一致",
    )

    # Prefetch overlap probe: while page 1 is being received by the business sink, the
    # background reader must already have parsed page 2 (hook fires on the producer thread).
    page2_parsed = threading.Event()
    overlap_seen = threading.Event()

    class PrefetchProbeDB(InMemoryBusinessDB):
        def receive(self, batch: Any) -> None:
            super().receive(batch)
            if batch.sequence == 1 and page2_parsed.wait(timeout=3.0):
                overlap_seen.set()

    probe_db = PrefetchProbeDB()
    probe_hooks = ImportHooks(on_page_parsed=lambda batch: page2_parsed.set() if batch.sequence == 2 else None)
    probe_result = LogImporter(samples.evt_small, page_size=2, prefetch=True).run(probe_db, probe_hooks)
    check(probe_result.completed and probe_result.sent_numbers == [1, 2, 3, 4, 5], "O3 预读探针完整交付 5 条")
    check(overlap_seen.is_set(), "O4 第二页在第一页业务接收期间已由后台线程解析（预读生效）")

    # prefetch=False uses the same ordered path synchronously.
    sync_result = LogImporter(samples.evt_small, page_size=2, prefetch=False).run(InMemoryBusinessDB())
    check(sync_result.sent_numbers == [1, 2, 3, 4, 5], "O5 关闭预读的同步分页同样按序交付")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the recovery-bookmark acceptance scenario")
    parser.add_argument(
        "--workdir",
        type=Path,
        default=DEFAULT_WORKDIR,
        help=f"directory for samples and bookmarks (default: {DEFAULT_WORKDIR})",
    )
    parser.add_argument("--clean", action="store_true", help="remove the work directory before running")
    args = parser.parse_args(argv)

    workdir: Path = args.workdir
    if args.clean and workdir.exists():
        shutil.rmtree(workdir)
    workdir.mkdir(parents=True, exist_ok=True)

    print("日志导入器恢复书签 · 端到端验收场景")
    print(f"仓库根: {_REPO_ROOT}")
    print(f"工作目录: {workdir.resolve()}")

    samples = prepare_demo_samples(workdir / "samples")
    print("本地小样本已就绪:")
    print(f"  EVT 小样本 : {samples.evt_small}")
    print(f"  EVTX 小样本: {samples.evtx_small}")
    print(f"  EVT 环形   : {samples.evt_ring.path}")
    print(f"  EVTX 两块  : {samples.evtx_two_chunk.path}")
    print(f"  同编号档案 : {samples.evt_same_numbers}")

    try:
        evt_report = two_stop_track(label="EVT", source=samples.evt_small, workdir=workdir / "evt", page_size=2)
        evtx_report = two_stop_track(label="EVTX", source=samples.evtx_small, workdir=workdir / "evtx", page_size=2)
        ring_side_checks(samples, workdir / "ring")
        evtx_block_boundary_checks(samples, workdir / "evtx-block")
        source_generation_checks(
            samples, workdir / "source", track_a_evt_bookmark=workdir / "evt" / "bookmark-page2-unconfirmed.json"
        )
        order_and_prefetch_checks(samples)
    except CheckFailure as exc:
        print(f"\n验收检查失败: {exc}", file=sys.stderr)
        return 1
    except Exception:
        traceback.print_exc()
        print("\n验收场景因异常中断", file=sys.stderr)
        return 2

    section("验收结论")
    print(f"  EVT  轨道A 业务重复范围: {evt_report['track_a_duplicates']}（期望 [3, 4]）")
    print(f"  EVT  轨道B 业务重复范围: {evt_report['track_b_duplicates']}（期望 []）")
    print(f"  EVTX 轨道A 业务重复范围: {evtx_report['track_a_duplicates']}（期望 [3, 4]）")
    print(f"  EVTX 轨道B 业务重复范围: {evtx_report['track_b_duplicates']}（期望 []）")
    print("  停止点书签快照:")
    print(f"    EVT 第二页解析未确认: {workdir / 'evt' / 'checkpoint-A-page2-parsed-unconfirmed.json'}")
    print(f"    EVT 第二页已确认    : {workdir / 'evt' / 'checkpoint-B-page2-confirmed.json'}")
    print(f"    EVTX 第二页解析未确认: {workdir / 'evtx' / 'checkpoint-A-page2-parsed-unconfirmed.json'}")
    print(f"    EVTX 第二页已确认    : {workdir / 'evtx' / 'checkpoint-B-page2-confirmed.json'}")
    print(f"  所有书签与状态产物保存在: {workdir.resolve()}")
    print("\nALL ACCEPTANCE CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
