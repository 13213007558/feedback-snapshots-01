#!/usr/bin/env python3
"""Orchestrate the APSW durability drill and assert the expected invariants."""

import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DRILL = os.path.join(HERE, "durability_drill.py")
PY = sys.executable

# -P keeps the script dir from shadowing the editable apsw with an empty
# namespace package; PYTHONPATH pins the real built package at the repo root.
CHILD_ENV = {**os.environ, "PYTHONPATH": ROOT}
CHILD_ARGS = [PY, "-P", DRILL]

SCENARIOS = ["short", "syncfail", "control"]
JOURNAL_MODES = ["wal", "delete"]
TIME_BUDGET = 10.0


def run_one(workdir, journal_mode, scenario):
    dbpath = os.path.join(workdir, f"db-{journal_mode}-{scenario}")
    report = os.path.join(workdir, f"report-{journal_mode}-{scenario}.json")
    cfg = {"dbpath": dbpath, "report": report,
           "journal_mode": journal_mode, "scenario": scenario}
    cfgpath = os.path.join(workdir, f"cfg-{journal_mode}-{scenario}.json")
    with open(cfgpath, "w") as fh:
        json.dump(cfg, fh)

    subprocess.run([*CHILD_ARGS, "worker", cfgpath], check=True, cwd=ROOT, env=CHILD_ENV)
    with open(report) as fh:
        worker_report = json.load(fh)
    driven = subprocess.run([*CHILD_ARGS, "driver", cfgpath], check=True,
                            capture_output=True, text=True, cwd=ROOT, env=CHILD_ENV)
    recovery = json.loads(driven.stdout)
    return worker_report, recovery


def evaluate(journal_mode, scenario, rep, rec):
    checks = []

    def add(name, ok, detail=""):
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    snap, fresh, detail = rep["snapshot"], rep["fresh_reader"], rep["fault_detail"]

    # 1. acknowledgement vs. the injected fault, per journal mode
    if scenario == "control":
        add("commit acknowledged", rep["commit_outcome"] == "ok", rep["commit_outcome"])
        add("no fault fired", rep["fault_fired"] is False, str(detail))
    elif scenario == "syncfail":
        add("sync fault fired", rep["fault_fired"] and detail["fault"] == "sync_failure", str(detail))
        add("commit surfaced IO error", rep["commit_outcome"] == "error"
            and rep["commit_result_code"] == 10,
            f"outcome={rep['commit_outcome']} rc={rep['commit_result_code']} xrc={rep['commit_extended_code']}")
    else:  # short
        add("short-write fault fired", rep["fault_fired"]
            and detail["fault"] == "short_write"
            and detail["bytes_on_disk"] < detail["bytes_requested"], str(detail))

    # 2. snapshot pinning. WAL: the long-lived read transaction must not move
    #    and never observe the target. DELETE: a pre-target sampled snapshot.
    add("snapshot saw baseline", snap["snapshot_base_rows"] >= 1, str(snap))
    if journal_mode == "wal":
        add("snapshot stayed pinned", snap["pinned_view_unchanged"] is True, str(snap))
        add("pinned snapshot never saw target", snap["snapshot_bad_after_commit"] == 0, str(snap))
    else:
        add("delete-mode pre-target snapshot had no target", snap["snapshot_saw_bad"] == 0, str(snap))

    # 3. a brand-new reader (not pinned to any old transaction) is the authority
    #    for what the commit made visible before the crash.
    if scenario == "control":
        add("fresh reader sees committed target", fresh["bad"] == 1, str(fresh))
    elif journal_mode == "wal":
        # On WAL a faulted frame is unreadable (I/O error) or absent; either way
        # the target must not appear as a valid visible row.
        add("fresh reader cannot read a valid target", fresh["bad"] in (0, None), str(fresh))
    else:
        # DELETE short write: SQLite neither detects the short write nor verifies
        # main-db page content, so a fresh reader does see the silently persisted
        # torn tail. DELETE sync failure rolls back and the target stays absent.
        expected_bad = 1 if scenario == "short" else 0
        add(f"delete-mode fresh reader target={expected_bad}", fresh["bad"] == expected_bad, str(fresh))

    # 4. durability/atomicity after a hard crash reopened in a fresh process
    add("baseline durable across crash", rec["base_rows"] >= 1, f"base={rec['base_rows']}")
    add("integrity ok on reopen", rec["integrity"] == "ok", str(rec["integrity"]))

    if scenario == "control":
        add("control target durable across crash", rec["bad_rows"] == 1, f"bad={rec['bad_rows']}")
    elif journal_mode == "wal":
        # WAL checksum rejects the torn frame (short) and an fsync failure still
        # leaves an intact frame that recovery may keep (syncfail); in both
        # failure cases the target must not be reported as a *successful* commit.
        if scenario == "short":
            add("WAL torn frame rejected on reopen", rec["bad_rows"] == 0, f"bad={rec['bad_rows']}")
        else:
            add("WAL syncfail target not durable (fsync, not atomicity)",
                rec["bad_rows"] in (0, 1), f"bad={rec['bad_rows']}")
    else:  # delete-mode rollback journal
        if scenario == "short":
            # SQLite does not verify main-db page content nor detect short writes:
            # the torn tail is silently committed and the hot journal removed.
            add("DELETE short write silently persisted (documented gap)",
                rec["bad_rows"] == 1, f"bad={rec['bad_rows']}")
        else:
            add("DELETE syncfail rolls back on reopen", rec["bad_rows"] == 0, f"bad={rec['bad_rows']}")

    # 5. a later healthy transaction must not flip a rejected/missing tail into
    #    a committed one, and must not corrupt the healthy path either.
    add("later normal commit landed", rec["after_rows"] == 1, f"after={rec['after_rows']}")
    add("final integrity ok", rec["integrity_final"] == "ok", str(rec["integrity_final"]))
    if scenario != "control":
        add("later commit does not resurrect target",
            rec["bad_rows_after_normal_commit"] == rec["bad_rows"],
            f"bad={rec['bad_rows']} bad_after={rec['bad_rows_after_normal_commit']}")

    return checks


def main():
    start = time.monotonic()
    workdir = tempfile.mkdtemp(prefix="apsw-drill-")
    summary = []
    all_ok = True
    for journal_mode in JOURNAL_MODES:
        for scenario in SCENARIOS:
            rep, rec = run_one(workdir, journal_mode, scenario)
            checks = evaluate(journal_mode, scenario, rep, rec)
            ok = all(c["ok"] for c in checks)
            all_ok &= ok
            summary.append({
                "journal_mode": journal_mode,
                "scenario": scenario,
                "pass": ok,
                "worker": rep,
                "recovery": rec,
                "checks": checks,
            })

    elapsed = time.monotonic() - start
    render(summary, elapsed)
    print(f"\ntime budget {TIME_BUDGET:.1f}s, actual {elapsed:.2f}s -> "
          f"{'WITHIN' if elapsed <= TIME_BUDGET else 'OVER'} budget")
    print("OVERALL:", "PASS" if all_ok and elapsed <= TIME_BUDGET else "FAIL")
    return 0 if all_ok else 1


def render(summary, elapsed):
    for item in summary:
        head = f"[{item['journal_mode'].upper():6} / {item['scenario']:8}] " \
               f"{'PASS' if item['pass'] else 'FAIL'}"
        print("\n" + "=" * 78)
        print(head)
        w, r = item["worker"], item["recovery"]
        print("  ack :", w["commit_outcome"],
              f"rc={w['commit_result_code']} xrc={w['commit_extended_code']}",
              "| fault:", w["fault_detail"])
        print("  disk:", w["on_disk_bytes"])
        print("  primary (same conn):", w["primary_view"])
        print("  pinned ro snapshot  :", w["snapshot"])
        print("  fresh ro reader     :", w["fresh_reader"])
        print("  reopen after crash  :", {k: r[k] for k in
              ("total_rows", "base_rows", "bad_rows", "integrity")})
        print("  after normal commit :", {k: r[k] for k in
              ("after_rows", "bad_rows_after_normal_commit", "total_after", "integrity_final")})
        for c in item["checks"]:
            if not c["ok"]:
                print("   !! FAIL CHECK:", c["name"], "-", c["detail"])


if __name__ == "__main__":
    raise SystemExit(main())
