"""Deterministic self-check for the W15 recovery toolkit and its drill case.

Runs with the standard-library interpreter (no Plyvel needed): parser unit
vectors, oracle-grade assertions on the generated evidence, classification
expectations for the three record classes, the 12 MiB memory bound and the
before/after integrity seal.  Exit code 0 means every assertion held.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from leveldb_raw import (read_varint, scan_sst, scan_wal, snappy_decompress)
from integrity import verify as integrity_verify
from scenario import (CASE_DIR, OUT_DIR, SEAL_DIR, MEM_BUDGET_MIB,
                      KEY_DELETED, KEY_HEALTHY, KEY_PRIMARY)

FAILURES: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    print(f"[{'PASS' if condition else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not condition else ""))
    if not condition:
        FAILURES.append(name)


def test_codec_units() -> None:
    # varint
    val, pos = read_varint(b"\xac\x02", 0)
    check("varint LEB128", val == 300 and pos == 2, f"got {val}@{pos}")
    # Snappy literal: tag 0x00 -> length 1, byte 'A'
    check("snappy literal", snappy_decompress(b"\x01\x00A") == b"A")
    # Snappy copy: emit one 'A' literal then copy offset 1 length 4.
    # varint uncompressed len=5; literal tag 0x00 + 'A'; copy-1 tag 0x01
    # (length code 0 -> len 4) followed by offset low byte 0x01.
    block = bytes([5, 0x00, ord("A"), 0x01, 0x01])
    check("snappy overlapping copy", snappy_decompress(block) == b"AAAAA",
          snappy_decompress(block).decode("latin1"))
    # A real compressed block from the case must decode to the known value.
    _entries, _events = scan_sst(str(CASE_DIR / "original" / "000007.ldb"))
    check("snappy real SST block decodes H ack204",
          bool(_entries) and _entries[0].value == b"ROUTE-NEW-ack204")


def test_physical_evidence() -> None:
    orig_sst = CASE_DIR / "original" / "000005.ldb"
    entries, events = scan_sst(str(orig_sst))
    by_key = {(e.user_key, e.internal_seq): e for e in entries}
    check("original old SST has K@seq1=ack100",
          by_key.get((KEY_PRIMARY, 1)) and by_key[(KEY_PRIMARY, 1)].value == b"PRIMARY-OLD-ack100")
    check("original old SST has D@seq2=live ack101",
          by_key.get((KEY_DELETED, 2)) and by_key[(KEY_DELETED, 2)].value == b"TEMP-LIVE-ack101")
    new_sst = CASE_DIR / "original" / "000007.ldb"
    entries_h, _ = scan_sst(str(new_sst))
    check("original new SST has H@ack204",
          len(entries_h) == 1 and entries_h[0].value == b"ROUTE-NEW-ack204")

    pre_wal = CASE_DIR / "copies" / "pre_compaction" / "000004.log"
    wal_entries, _ = scan_wal(str(pre_wal))
    seqs = [(e.internal_seq, e.user_key, e.entry_type, e.value) for e in wal_entries]
    check("pre WAL has exactly 4 interleaved batches seq4-7",
          [s for s, _, _, _ in seqs] == [4, 5, 6, 7], str([s for s, _, _, _ in seqs]))
    k2 = [e for e in wal_entries if e.user_key == KEY_PRIMARY and e.internal_seq == 5]
    check("pre WAL K latest = ack202", bool(k2) and k2[0].value == b"PRIMARY-T2-FINAL-ack202")
    d_del = [e for e in wal_entries if e.user_key == KEY_DELETED and e.internal_seq == 6]
    check("pre WAL D seq6 is a deletion tombstone",
          bool(d_del) and d_del[0].entry_type == 0 and d_del[0].value == b"")
    h_new = [e for e in wal_entries if e.user_key == KEY_HEALTHY and e.internal_seq == 7]
    check("pre WAL H seq7 = ack204", bool(h_new) and h_new[0].value == b"ROUTE-NEW-ack204")

    bad_man = CASE_DIR / "original" / "MANIFEST-000002"
    from leveldb_raw import scan_manifest
    _edits, events = scan_manifest(str(bad_man))
    check("garbage post MANIFEST reported as corruption",
          any(e.get("kind") == "corruption" for e in events), json.dumps(events))


def test_classifications() -> None:
    cls_path = OUT_DIR / "classifications.json"
    check("classifications.json exists", cls_path.exists())
    cls = json.loads(cls_path.read_text(encoding="utf-8"))
    check("all cross checks pass", all(c["ok"] for c in cls["cross_checks"]),
          json.dumps([c["name"] for c in cls["cross_checks"] if not c["ok"]], ensure_ascii=False))

    kv = cls["key_verdicts"]
    k = kv[KEY_PRIMARY.decode()]
    d = kv[KEY_DELETED.decode()]
    h = kv[KEY_HEALTHY.decode()]
    check("K post repair = old-generation trap (ack100)",
          k["post_repair"]["class"] == "old_generation_pending"
          and k["post_repair"]["ack"] == 100 and k["final_disposition"] == "pending_verify",
          json.dumps(k["post_repair"], ensure_ascii=False))
    check("K pre repair matches truth ack202",
          k["pre_repair"]["matches_truth"] and k["pre_repair"]["ack"] == 202)
    check("D post repair = deleted resurrection (ack101)",
          d["post_repair"]["class"] == "deleted_resurrected_pending"
          and d["post_repair"]["ack"] == 101 and d["final_disposition"] == "pending_verify",
          json.dumps(d["post_repair"], ensure_ascii=False))
    check("D truth is confirmed delete ack203 and pre repair hides it",
          d["truth"]["confirm_no"] == 203 and d["pre_repair"]["present"] is False
          and d["pre_repair"]["matches_truth"])
    check("H is complete authoritative ack204",
          h["post_repair"]["class"] == "complete_authoritative"
          and h["final_disposition"] == "authoritative" and h["pre_repair"]["matches_truth"])

    rows = cls["record_rows"]
    exposed_pairs = sorted({(r["key"], r["ack"]) for r in rows if r["exposed_by_post_repair"]})
    check("post repair exposes exactly K-old100, D-live101, H-new204 across channels",
          exposed_pairs == sorted([(KEY_PRIMARY.decode(), 100),
                                    (KEY_DELETED.decode(), 101),
                                    (KEY_HEALTHY.decode(), 204)]),
          json.dumps(exposed_pairs, ensure_ascii=False))
    trap_pairs = {(r["key"], r["ack"]) for r in rows
                  if r["exposed_by_post_repair"]
                  and r["classification"] in ("old_generation_pending",
                                              "deleted_resurrected_pending")}
    check("the two dangerous salvage traps are flagged pending",
          trap_pairs == {(KEY_PRIMARY.decode(), 100), (KEY_DELETED.decode(), 101)},
          json.dumps(sorted(trap_pairs), ensure_ascii=False))

    mem = json.loads((OUT_DIR / "memory-report.json").read_text(encoding="utf-8"))
    check("memory report within 12 MiB working set",
          mem["within_budget"] and mem["metrics"]["max_checker_working_set_mib"] < MEM_BUDGET_MIB,
          json.dumps(mem["metrics"]))


def test_integrity() -> None:
    seal = SEAL_DIR / "manifest_before.json"
    check("seal file exists", seal.exists())
    rc = integrity_verify(seal)
    check("integrity verify returns 0", rc == 0, f"rc={rc}")


def main() -> int:
    test_codec_units()
    test_physical_evidence()
    test_classifications()
    test_integrity()
    print()
    if FAILURES:
        print(f"SELFTEST FAILED: {len(FAILURES)} failure(s): {FAILURES}")
        return 1
    print("SELFTEST OK: codec, physical readback, three-class classification, "
          "memory bound and evidence integrity all verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
