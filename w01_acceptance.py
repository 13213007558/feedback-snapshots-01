#!/usr/bin/env python3
"""FB-20261209-SS-W01 acceptance harness for nested staged recovery.

Drives the python-lsm-db binding through the collector scenario described in
the task prompt:

  * one long write session confirms several small groups early (durable
    segment boundaries via lsm_segments.SegmentedIndex);
  * an inner revocable layer is rolled back independently;
  * a tail group stays uncertain (uncommitted) when the process exits
    abnormally under pressure;
  * a concurrent read snapshot keeps its original view;
  * a ~16 MiB database reopens in under 2 s and healthy small writes keep
    their throughput.

The script is stdlib-only apart from `lsm` (and `lsm_segments`).  Every
crash/check is a real child process so that `os._exit`/SIGKILL and reopen
behaviour are exercised across process boundaries.

Subcommands: seed, writer, verify, snapshot-reader, bench, run-all.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from lsm import LSM  # noqa: E402
from lsm_segments import SegmentedIndex  # noqa: E402

GROUP_PREFIX = b"w01g-"
BAD_PREFIX = b"w01bad-"
TAIL_PREFIX = b"w01tail-"
SEED_PREFIX = b"w01seed-"


def gkey(g, i):
    return ("%s%02d-%07d" % (GROUP_PREFIX.decode(), g, i)).encode()


def gval(g, i, vsize):
    return ("G%02d-%07d-" % (g, i)).encode() + (b"g" * vsize)


def bkey(i):
    return ("%s%07d" % (BAD_PREFIX.decode(), i)).encode()


def bval(i, vsize):
    return ("B%07d-" % i).encode() + (b"b" * vsize)


def tkey(i):
    return ("%s%07d" % (TAIL_PREFIX.decode(), i)).encode()


def tval(i, vsize):
    return ("T%07d-" % i).encode() + (b"t" * vsize)


def seed_key(i):
    return ("%s%08d" % (SEED_PREFIX.decode(), i)).encode()


def seed_val(i):
    return ("S%08d-" % i).encode() + (b"s" * 120)


# ---------------------------------------------------------------------------
# Subcommand implementations (run inside child processes)
# ---------------------------------------------------------------------------

def cmd_seed(args):
    path = args.path
    db = LSM(path)
    target = args.mib * 1024 * 1024
    written = 0
    i = 0
    t0 = time.time()
    while written < target:
        with db.transaction():
            for _ in range(200):
                k = seed_key(i)
                v = seed_val(i)
                db[k] = v
                written += len(k) + len(v)
                i += 1
    db.close()
    print(json.dumps({"seed_keys": i, "seed_seconds": round(time.time() - t0, 3),
                      "db_bytes": os.path.getsize(path)}))


def _crash(kind):
    sys.stdout.flush()
    sys.stderr.flush()
    if kind == "kill":
        os.kill(os.getpid(), 9)
    os._exit(9)


def _start_watchdog(delay, kind):
    if delay and delay > 0:
        import threading

        def _watch():
            time.sleep(delay)
            sys.stderr.write("W01 watchdog SIGKILL after %.3fs\n" % delay)
            sys.stderr.flush()
            os.kill(os.getpid(), 9)

        threading.Thread(target=_watch, daemon=True).start()


def _pressure_worker(db, stop):
    while not stop.is_set():
        try:
            db.work(2, 256)
        except Exception:
            time.sleep(0.01)
        time.sleep(0.005)


def cmd_writer(args):
    _start_watchdog(args.delay, args.kill)
    db = LSM(args.path)
    stop = None
    th = None
    if args.worker_thread:
        import threading
        stop = threading.Event()
        th = threading.Thread(target=_pressure_worker, args=(db, stop), daemon=True)
        th.start()

    def phase(tag):
        sys.stderr.write("W01PHASE %s t=%.3f\n" % (tag, time.time() - T0))
        sys.stderr.flush()

    global T0
    T0 = time.time()

    if args.protocol == "segmented":
        si = SegmentedIndex.from_db(db, args.path)

        for g in range(args.groups):
            items = [(gkey(g, i), gval(g, i, args.vsize)) for i in range(args.group_keys)]
            si.confirm_group(g, items)
            phase("group-%d" % g)
            if args.work_between:
                try:
                    db.work(2, 512)
                except Exception:
                    pass
            if args.crash_at in ("group-%d" % g, "after-group-%d" % g):
                _crash(args.kill)

        si.revoke_layer([(bkey(i), bval(i, args.vsize)) for i in range(args.bad_keys)])
        phase("revoke")
        if args.crash_at in ("revoke", "after-revoke", "bad-rollback"):
            _crash(args.kill)

        si.begin_tail()
        for i in range(args.tail_keys):
            db[tkey(i)] = tval(i, args.vsize)
        phase("tail")
        if args.crash_at in ("tail", "after-tail"):
            _crash(args.kill)

        if args.crash_at == "clean":
            si.commit_tail()
            si.close()
            phase("clean-done")
            return
        # watchdog-only runs reach here only if the delay expired late;
        # treat as clean completion.
        si.commit_tail()
        si.close()
        phase("done")
        return

    # Raw nested savepoint protocol (characterization of the engine's
    # intended nesting semantics): one outer block, stage inner commits.
    db.begin()
    phase("outer")
    if args.crash_at == "outer":
        _crash(args.kill)
    for g in range(args.groups):
        db.begin()
        for i in range(args.group_keys):
            db[gkey(g, i)] = gval(g, i, args.vsize)
        db.commit()  # stage pop, no LOG_COMMIT
        phase("group-%d" % g)
        if args.crash_at in ("group-%d" % g, "after-group-%d" % g):
            _crash(args.kill)

    db.begin()
    for i in range(args.bad_keys):
        db[bkey(i)] = bval(i, args.vsize)
    phase("bad-written")
    if args.crash_at == "bad-written":
        _crash(args.kill)
    db.rollback(keep_transaction=True)
    db.commit()
    phase("bad-rolled-back")
    if args.crash_at in ("revoke", "after-revoke", "bad-rollback"):
        _crash(args.kill)

    db.begin()
    for i in range(args.tail_keys):
        db[tkey(i)] = tval(i, args.vsize)
    phase("tail")
    if args.crash_at in ("tail", "after-tail"):
        _crash(args.kill)

    if args.crash_at == "clean":
        db.commit()
        db.commit()
        db.close()
        phase("clean-done")
        return
    db.commit()
    db.commit()
    db.close()
    phase("done")


T0 = time.time()


def _has(db, key):
    try:
        db.fetch(key)
        return True
    except KeyError:
        return False


def cmd_verify(args):
    t0 = time.time()
    db = LSM(args.path)
    open_s = time.time() - t0
    groups = []
    for g in range(args.groups):
        c = sum(1 for i in range(args.group_keys) if _has(db, gkey(g, i)))
        groups.append(c)
    bad = sum(1 for i in range(args.bad_keys) if _has(db, bkey(i)))
    tail = sum(1 for i in range(args.tail_keys) if _has(db, tkey(i)))
    seed = 0
    with db.cursor() as cur:
        for k, _v in cur:
            if k.startswith(SEED_PREFIX):
                seed += 1
    t_close = time.time()
    db.close()
    close_s = time.time() - t_close
    print(json.dumps({
        "open_s": round(open_s, 4),
        "close_s": round(close_s, 4),
        "total_s": round(time.time() - t0, 3),
        "groups": groups,
        "bad": bad,
        "tail": tail,
        "seed": seed,
    }))


def cmd_snapshot_reader(args):
    """Pin a cursor snapshot before the writer runs and report its view."""
    db = LSM(args.path)
    cur = db.cursor()
    cur.__enter__()  # positions at first() and pins the client snapshot
    try:
        time.sleep(args.duration)
        group_seen = 0
        seed_seen = 0
        # Re-iterate the same pinned cursor snapshot.
        cur.first()
        for k, _v in cur:
            if k.startswith(GROUP_PREFIX):
                group_seen += 1
            elif k.startswith(SEED_PREFIX):
                seed_seen += 1
        print(json.dumps({"snapshot_group_keys": group_seen,
                          "snapshot_seed_keys": seed_seen}))
    finally:
        cur.__exit__(None, None, None)
        db.close()


def cmd_bench(args):
    path = args.path
    if os.path.exists(path):
        for suf in ("", "-log", "-shm"):
            try:
                os.remove(path + suf)
            except OSError:
                pass
    db = LSM(path)
    value = b"v" * args.value_size

    def timed(label, fn, ops):
        t0 = time.time()
        fn()
        dt = time.time() - t0
        print(json.dumps({"bench": label, "ops": ops, "seconds": round(dt, 4),
                          "ops_per_s": round(ops / dt, 1),
                          "us_per_op": round(dt / ops * 1e6, 1)}))
        return dt

    n = args.ops
    # Healthy small writes, each auto-committed (the collector's index writes).
    def autocommit():
        for i in range(n):
            db[("bench-auto-%08d" % i).encode()] = ("a%08d-" % i).encode() + value
    timed("autocommit_small", autocommit, n)

    def batched():
        with db.transaction():
            for i in range(n):
                db[("bench-batch-%08d" % i).encode()] = ("b%08d-" % i).encode() + value
    timed("one_transaction", batched, n)

    si = SegmentedIndex.__new__(SegmentedIndex)
    si.path = path
    si.db = db
    si._closed = False
    group = args.group_size
    ng = (n + group - 1) // group

    def segmented():
        for g in range(ng):
            items = [(("bench-seg-%04d-%08d" % (g, i)).encode(),
                      ("s%04d%08d-" % (g, i)).encode() + value)
                     for i in range(min(group, n - g * group))]
            si.confirm_group(g, items)
    timed("segmented_groups", segmented, n)
    db.close()


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def _run_child(argv, timeout, cwd=None):
    return subprocess.run([sys.executable, os.path.abspath(__file__)] + argv,
                          capture_output=True, text=True, timeout=timeout, cwd=cwd)


def _json_from_output(text):
    for line in reversed(text.strip().splitlines()):
        try:
            return json.loads(line)
        except json.JSONDecodeError:
            continue
    return None


def _copy_template(template, dst):
    shutil.copy(template, dst)
    for suf in ("-log", "-shm"):
        src = template + suf
        if os.path.exists(src):
            shutil.copy(src, dst + suf)
        else:
            try:
                os.remove(dst + suf)
            except OSError:
                pass


def run_matrix(workdir, mib, quick, timeout):
    template = os.path.join(workdir, "seed.lsm")
    seed_args = ["seed", template, "--mib", str(mib)]
    r = _run_child(seed_args, timeout=180)
    seed_info = _json_from_output(r.stdout) or {}
    if r.returncode != 0:
        raise RuntimeError("seed failed: %s\n%s" % (r.returncode, r.stderr[-2000:]))

    groups = 4 if quick else 6
    gkeys = 600 if quick else 1200
    vsize = 96
    bad = 400 if quick else 800
    tail = 400 if quick else 800
    scenarios = [
        ("after-group-1", "exit", "group", 1),
        ("after-group-%d" % (groups - 1), "exit", "group", groups - 1),
        ("after-revoke", "exit", "revoke", None),
        ("after-tail", "exit", "tail", None),
        ("after-tail-kill", "kill", "tail", None),
    ]
    checks = []
    max_open = 0.0
    for name, kill, expect, gidx in scenarios:
        dbp = os.path.join(workdir, "case-%s.lsm" % name)
        _copy_template(template, dbp)
        wargs = ["writer", dbp, "--protocol", "segmented", "--crash-at",
                 name.replace("-kill", ""), "--kill", kill,
                 "--groups", str(groups), "--group-keys", str(gkeys),
                 "--vsize", str(vsize), "--bad-keys", str(bad),
                 "--tail-keys", str(tail)]
        try:
            w = _run_child(wargs, timeout=timeout)
            wrc = w.returncode
            werr = w.stderr[-1200:]
        except subprocess.TimeoutExpired:
            wrc = "TIMEOUT"
            werr = "writer timed out"
        vargs = ["verify", dbp, "--groups", str(groups), "--group-keys", str(gkeys),
                 "--bad-keys", str(bad), "--tail-keys", str(tail)]
        try:
            v = _run_child(vargs, timeout=timeout)
            vinfo = _json_from_output(v.stdout)
            vrc = v.returncode
            verr = v.stderr[-1200:]
        except subprocess.TimeoutExpired:
            vinfo = None
            vrc = "TIMEOUT"
            verr = "verify timed out (possible recovery/close spin)"
        if vinfo:
            max_open = max(max_open, vinfo.get("open_s", 0.0), vinfo.get("close_s", 0.0))

        problems = []
        if vrc != 0 or vinfo is None:
            problems.append("verify rc=%s %s" % (vrc, verr))
        else:
            counts = vinfo["groups"]
            if expect == "group":
                for g in range(groups):
                    want = gkeys if g <= gidx else 0
                    if counts[g] != want:
                        problems.append("group %d count %d != %d" % (g, counts[g], want))
                if vinfo["bad"] != 0:
                    problems.append("revoked layer visible: bad=%d" % vinfo["bad"])
                if vinfo["tail"] != 0:
                    problems.append("tail visible after group crash: tail=%d" % vinfo["tail"])
            else:
                for g, c in enumerate(counts):
                    if c != gkeys:
                        problems.append("confirmed group %d count %d != %d" % (g, c, gkeys))
                if vinfo["bad"] != 0:
                    problems.append("revoked layer visible: bad=%d" % vinfo["bad"])
                want_tail = 0
                if expect == "tail":
                    want_tail = 0  # tail was never committed -> must stay absent
                if vinfo["tail"] != want_tail:
                    problems.append("tail count %d != %d (uncertain tail borrowed commit state)"
                                    % (vinfo["tail"], want_tail))
        checks.append({"scenario": name, "writer_rc": wrc, "verify_rc": vrc,
                       "info": vinfo, "problems": problems,
                       "writer_stderr_tail": werr if wrc not in (9, -9) else ""})
        print("[matrix] %-18s writer=%s verify=%s %s"
              % (name, wrc, vrc, "OK" if not problems else "FAIL " + ";".join(problems)),
              flush=True)

    return seed_info, checks, max_open


def run_snapshot(workdir, timeout, quick):
    path = os.path.join(workdir, "snap.lsm")
    template = os.path.join(workdir, "seed.lsm")
    _copy_template(template, path)
    duration = 3 if quick else 8
    reader = subprocess.Popen(
        [sys.executable, os.path.abspath(__file__), "snapshot-reader", path,
         "--duration", str(duration)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(1.0)
    groups = 3 if quick else 4
    gkeys = 300 if quick else 600
    wargs = ["writer", path, "--protocol", "segmented", "--crash-at", "clean",
             "--kill", "exit", "--groups", str(groups), "--group-keys", str(gkeys),
             "--vsize", "96", "--bad-keys", "200", "--tail-keys", "200"]
    w = _run_child(wargs, timeout=timeout)
    try:
        rout, rerr = reader.communicate(timeout=duration + 20)
    except subprocess.TimeoutExpired:
        reader.kill()
        rout, rerr = reader.communicate()
    rinfo = _json_from_output(rout) or {}
    v = _run_child(["verify", path, "--groups", str(groups), "--group-keys", str(gkeys),
                    "--bad-keys", "200", "--tail-keys", "200"], timeout=timeout)
    vinfo = _json_from_output(v.stdout) or {}
    ok = (reader.returncode == 0 and rinfo.get("snapshot_group_keys") == 0
          and rinfo.get("snapshot_seed_keys", 0) > 0
          and v.returncode == 0 and all(c == gkeys for c in vinfo.get("groups", [])))
    print("[snapshot] reader=%s %s fresh_groups=%s -> %s"
          % (reader.returncode, rinfo, vinfo.get("groups"), "OK" if ok else "FAIL"),
          flush=True)
    return {"ok": ok, "reader_rc": reader.returncode, "reader": rinfo,
            "reader_stderr": rerr[-800:], "fresh_verify": vinfo,
            "writer_rc": w.returncode, "writer_stderr": w.stderr[-800:]}


def run_bench(workdir, quick):
    path = os.path.join(workdir, "bench.lsm")
    ops = 4000 if quick else 20000
    r = _run_child(["bench", path, "--ops", str(ops), "--group-size", "200",
                    "--value-size", "64"], timeout=300)
    rows = []
    for line in r.stdout.strip().splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    auto = next((x["ops_per_s"] for x in rows if x["bench"] == "autocommit_small"), 0)
    return {"rows": rows, "autocommit_ops_per_s": auto, "returncode": r.returncode,
            "stderr": r.stderr[-800:]}


def cmd_run_all(args):
    workdir = os.path.abspath(args.workdir)
    os.makedirs(workdir, exist_ok=True)
    t0 = time.time()
    seed_info, checks, max_open = run_matrix(workdir, args.mib, args.quick, args.timeout)
    snap = run_snapshot(workdir, args.timeout, args.quick)
    bench = run_bench(workdir, args.quick)
    problems = []
    for c in checks:
        problems.extend(c["problems"])
    if not snap["ok"]:
        problems.append("concurrent snapshot view changed: %s" % snap.get("reader"))
    sla_limit = 2.0
    sla_ok = max_open < sla_limit
    if not sla_ok:
        problems.append("recovery/close took %.3fs >= %.1fs" % (max_open, sla_limit))
    auto_ops = bench["autocommit_ops_per_s"]
    floor = 2000.0
    bench_ok = auto_ops >= floor
    if not bench_ok:
        problems.append("small-write throughput %.1f ops/s below floor %.0f" % (auto_ops, floor))
    result = {
        "question_id": "FB-20261209-SS-W01",
        "pass": not problems,
        "elapsed_s": round(time.time() - t0, 2),
        "seed": seed_info,
        "matrix": checks,
        "snapshot": snap,
        "bench": bench,
        "sla": {"max_open_or_close_s": max_open, "limit_s": sla_limit, "ok": sla_ok},
        "throughput": {"autocommit_ops_per_s": auto_ops, "floor_ops_per_s": floor, "ok": bench_ok},
        "problems": problems,
    }
    out = os.path.join(workdir, "w01_result.json")
    with open(out, "w") as fh:
        json.dump(result, fh, indent=2, sort_keys=True)
    print("W01_RESULT " + json.dumps({"pass": result["pass"], "problems": problems,
                                     "max_open_s": max_open,
                                     "auto_ops/s": auto_ops,
                                     "elapsed_s": result["elapsed_s"]}))
    print("result file: %s" % out)
    sys.exit(0 if result["pass"] else 1)


def build_parser():
    p = argparse.ArgumentParser(description="W01 nested staged recovery acceptance harness")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("seed"); s.add_argument("path"); s.add_argument("--mib", type=int, default=16)
    s.set_defaults(func=cmd_seed)

    w = sub.add_parser("writer")
    w.add_argument("path")
    w.add_argument("--protocol", choices=["segmented", "nested"], default="segmented")
    w.add_argument("--crash-at", default="after-tail")
    w.add_argument("--kill", choices=["exit", "kill"], default="exit")
    w.add_argument("--groups", type=int, default=6)
    w.add_argument("--group-keys", type=int, default=1200)
    w.add_argument("--vsize", type=int, default=96)
    w.add_argument("--bad-keys", type=int, default=800)
    w.add_argument("--tail-keys", type=int, default=800)
    w.add_argument("--worker-thread", action="store_true")
    w.add_argument("--work-between", action="store_true")
    w.add_argument("--delay", type=float, default=0)
    w.set_defaults(func=cmd_writer)

    v = sub.add_parser("verify")
    v.add_argument("path"); v.add_argument("--groups", type=int, default=6)
    v.add_argument("--group-keys", type=int, default=1200)
    v.add_argument("--bad-keys", type=int, default=800)
    v.add_argument("--tail-keys", type=int, default=800)
    v.set_defaults(func=cmd_verify)

    r = sub.add_parser("snapshot-reader")
    r.add_argument("path"); r.add_argument("--duration", type=float, default=8)
    r.set_defaults(func=cmd_snapshot_reader)

    b = sub.add_parser("bench")
    b.add_argument("path"); b.add_argument("--ops", type=int, default=20000)
    b.add_argument("--group-size", type=int, default=200)
    b.add_argument("--value-size", type=int, default=64)
    b.set_defaults(func=cmd_bench)

    a = sub.add_parser("run-all")
    a.add_argument("--workdir", required=True)
    a.add_argument("--mib", type=int, default=16)
    a.add_argument("--timeout", type=int, default=60)
    a.add_argument("--quick", action="store_true")
    a.set_defaults(func=cmd_run_all)
    return p


if __name__ == "__main__":
    args = build_parser().parse_args()
    args.func(args)
