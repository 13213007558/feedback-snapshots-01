#!/usr/bin/env python3
# Purpose: executable demonstration / self-check of the frozen-summary
#   acceptance scenario.  It builds two local EVTX logs from the repository
#   fixtures that both contain record number 1, cross-reads them, closes the
#   first source, compares its frozen summary before/after closing, reuses
#   the first path for the second source, and verifies provenance and field
#   states.  Exits non-zero if any acceptance assertion fails.
#
#   Run from the repository root:
#     python -m evtx_scripts.evtx_freeze_scenario
import os
import sys
import shutil
import hashlib
import tempfile

import Evtx.Evtx as evtx
import Evtx.summary as frozen

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(REPO_ROOT, "tests", "data")
SOURCE_A = os.path.join(DATA_DIR, "security.evtx")
SOURCE_B = os.path.join(DATA_DIR, "issue_43.evtx")
RECORD_NUM = 1

SCOPE_A = [
    "EventID",
    "Channel",
    "Computer",
    "Provider@Name",
    "TimeCreated@SystemTime",
    "Data:UtcTime",
    ("TargetUserName", "Data:TargetUserName"),
]
SCOPE_B = ["EventID", "Channel", "Computer", "Provider@Name", "Data:UtcTime"]


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check(condition, message):
    if not condition:
        raise AssertionError("CHECK FAILED: {}".format(message))
    print("  ok - {}".format(message))


def main():
    if not (os.path.exists(SOURCE_A) and os.path.exists(SOURCE_B)):
        print("fixtures not found under {}; run from a checkout with tests/data".format(DATA_DIR), file=sys.stderr)
        return 2

    workdir = tempfile.mkdtemp(prefix="evtx-freeze-scenario-", dir=os.environ.get("TMPDIR") or None)
    try:
        path_p = os.path.join(workdir, "review.evtx")
        path_q = os.path.join(workdir, "other.evtx")
        shutil.copyfile(SOURCE_A, path_p)
        shutil.copyfile(SOURCE_B, path_q)
        hash_a = sha256_of(path_p)
        hash_b = sha256_of(path_q)
        print("Prepared two same-numbered local logs in {}".format(workdir))

        book = frozen.SourceBook()

        log_a = evtx.Evtx(path_p)
        log_a.__enter__()
        log_b = evtx.Evtx(path_q)
        log_b.__enter__()
        try:
            print("\n[1] Cross-read both sources while contexts are open")
            summary_a = book.freeze(log_a, RECORD_NUM, SCOPE_A, label="source-A-security")
            summary_b = book.freeze(log_b, RECORD_NUM, SCOPE_B, label="source-B-sysmon")
            before = summary_a.to_dict()
            check(
                summary_a.value("EventID") == "4608",
                "A frozen EventID=4608 (got {!r})".format(summary_a.value("EventID")),
            )
            check(summary_a.value("Channel") == "Security", "A frozen Channel=Security")
            check(
                summary_a.field("Data:UtcTime").state == frozen.FieldState.MISSING,
                "A EventData.UtcTime is genuinely missing",
            )
            check(summary_b.value("EventID") == "16", "B frozen EventID=16 (same record number {})".format(RECORD_NUM))
            check(summary_b.value("Data:UtcTime") == "2017-09-03 12:53:24.655", "B EventData.UtcTime read")
            check(
                summary_a.field("Level").state == frozen.FieldState.UNVERIFIED,
                "out-of-scope Level is explicit UNVERIFIED",
            )
            check(summary_a.source.sha256 == hash_a, "A provenance carries actual content sha256")
            check(
                summary_a.location.offset == 0x1200 and summary_a.location.chunk_offset == 0x1000,
                "A record location recorded",
            )
        finally:
            print("\n[2] Close source A first (B stays open)")
            log_a.__exit__(None, None, None)

        print("\n[3] Compare frozen A before/after close and display its report")
        after = summary_a.to_dict()
        check(after == before, "frozen identifiers/fields identical after Evtx context exit")
        report = str(summary_a)
        print(report)
        check(
            "4608" in report and "Security" in report and hash_a in report,
            "offline report shows A values and source identity",
        )
        check(
            summary_a.field("Keywords").state == frozen.FieldState.UNVERIFIED,
            "post-close unfrozen access stays UNVERIFIED",
        )

        print("\n[4] Reopen the genuine A original to verify an unfrozen field")
        verified = summary_a.verify(["Level"])
        check(
            verified[0].state == frozen.FieldState.READ and verified[0].value == "0",
            "reopen verifies Level=0 from the original A",
        )

        print("\n[5] Filename reuse: place source B at A's path and reopen the same path")
        shutil.copyfile(path_q, path_p)
        current = frozen.SourceIdentity.identify(path_p)
        check(
            current.sha256 == hash_b and current.fingerprint != summary_a.fingerprint, "path P now holds source B bytes"
        )
        with evtx.Evtx(path_p) as log_c:
            summary_c = book.freeze(log_c, RECORD_NUM, SCOPE_A, label="source-C-reused-path")
        check(summary_c.record_num == summary_a.record_num == 1, "new source has the same record number")
        check(
            summary_c.value("EventID") == "16" and summary_c.value("Computer") == "DESKTOP-DF4ULDE",
            "same path/number now yields B's fields",
        )
        check(summary_c.fingerprint != summary_a.fingerprint, "frozen identities distinguish the two sources")
        check(
            book.get(path=path_p, record_num=1, source=summary_a.source) is summary_a,
            "book keeps old summary bound to A identity",
        )
        check(
            book.get(path=path_p, record_num=1, source=current) is summary_c,
            "book attributes the new summary to the current identity",
        )
        _, historical, changed = book.check_path_reuse(path_p)
        check(
            changed and {item.label for item in historical} == {"source-A-security", "source-C-reused-path"},
            "path-reuse detection surfaces both historical summaries without merging",
        )
        check("DESKTOP-DF4ULDE" not in str(summary_a), "old A report is not re-attributed to the new log")

        print("\n[6] Reopening the old A summary at the reused path is refused")
        try:
            summary_a.verify(["Level"])
        except frozen.SourceIdentityMismatchError:
            print("  ok - SourceIdentityMismatchError raised instead of reading the new log")
        else:
            raise AssertionError("CHECK FAILED: identity mismatch was not detected after filename reuse")

        log_b.__exit__(None, None, None)
        print("\nSCENARIO PASS: frozen summaries survive context close, keep three field states,")
        print("mark actual source/location, and survive same-path filename reuse without mis-attribution.")
        return 0
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
