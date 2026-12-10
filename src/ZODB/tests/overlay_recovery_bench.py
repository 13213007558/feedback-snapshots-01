"""Standalone acceptance/benchmark driver for W19 overlay recovery.

Builds a ~32 MiB read-only ZODB base plus a crashed DemoStorage-style
overlay (confirmed supplements, a cross-layer reference graph, an
unfinished checkpoint tail and a pack interrupted in the rename swap
window), then measures recovery time and extra RSS.

Run directly with the workspace interpreter, e.g.::

    .venv/bin/python -m ZODB.tests.overlay_recovery_bench all WORK 32

The ``testOverlayRecovery`` performance test shells out to this module.
The class below is defined at module top level so records pickled by the
``build`` step resolve in every child invocation (the script is run as
``__main__`` in each process).
"""

import json
import os
import pickle
import resource
import shutil
import sys
import time

from persistent import Persistent

SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if SRC not in sys.path:
    sys.path.insert(0, SRC)


class BenchDoc(Persistent):
    def __init__(self, name="", **kw):
        self.name = name
        for key, value in kw.items():
            setattr(self, key, value)


def paths(workdir):
    return (os.path.join(workdir, "base.fs"),
            os.path.join(workdir, "changes.fs"))


def build_scene(workdir, mb=32):
    import transaction
    from ZODB import DB
    from ZODB.DemoStorage import DemoStorage
    from ZODB.FileStorage import FileStorage
    from ZODB.utils import p64, z64

    bp, cp = paths(workdir)
    shutil.rmtree(workdir, ignore_errors=True)
    os.makedirs(workdir)

    base = FileStorage(bp)
    db = DB(base)
    conn = db.open()
    root = conn.root()
    root["docA"] = BenchDoc("A", attr="BASE_A")
    root["docB"] = BenchDoc("B", attr="BASE_B")
    root["anchor"] = BenchDoc("anchor", attr="BASE_ANCHOR")
    root["docA"].ref = root["anchor"]

    payload_per = 7000
    pad_count = (mb * 1024 * 1024) // payload_per
    for index in range(pad_count):
        root["pad%06d" % index] = BenchDoc(
            "pad", data=bytes((index * 13 + offset) & 255
                              for offset in range(payload_per)))
    transaction.commit()
    oid_a = root["docA"]._p_oid
    oid_b = root["docB"]._p_oid
    oid_anchor = root["anchor"]._p_oid
    conn.close()
    db.close()
    base.close()

    base_ro = FileStorage(bp, read_only=True)
    changes = FileStorage(cp)
    demo = DemoStorage(base=base_ro, changes=changes)
    overlay_db = DB(demo)

    conn = overlay_db.open()
    conn.root()["docA"].attr = "OVERLAY_V1"
    transaction.commit()
    conn.close()

    conn = overlay_db.open()
    root = conn.root()
    root["docA"].attr = "CONFIRMED_A"
    root["docA"].supplement = "已确认补录"
    case = BenchDoc("case", label="OVERLAY_CASE")
    case.target = root["docA"]
    root["case"] = case
    transaction.commit()
    conn.close()

    conn = overlay_db.open()
    conn.root()["docB"].attr = "CONCURRENT_B"
    transaction.commit()
    conn.close()
    overlay_db.close()
    demo.close()

    tid_handle = FileStorage(cp, read_only=True)
    tid_b = tid_handle.getTid(oid_b)
    tid_handle.close()

    class FakeTransaction:
        user = b"investigator"
        description = b"unfinished supplement"
        extension_bytes = b""

    writer = FileStorage(cp)
    fake = FakeTransaction()
    writer.tpc_begin(fake)
    writer.store(oid_b, tid_b,
                 pickle.dumps({"attr": "UNFINISHED_B"}), "", fake)
    oid_new = p64(0x7FFFFFFFF001)
    writer.store(oid_new, z64,
                 pickle.dumps({"attr": "BRAND_NEW_UNFINISHED"}), "", fake)
    writer.tpc_vote(fake)
    writer.close()

    packer = FileStorage(cp)
    real_rename = os.rename

    def crashing_rename(src, dst):
        src_abs = os.path.abspath(str(src))
        dst_abs = os.path.abspath(str(dst))
        if (src_abs == os.path.abspath(cp + ".pack") and
                dst_abs == os.path.abspath(cp)):
            raise OSError("injected interruption in pack swap window")
        return real_rename(src, dst)

    os.rename = crashing_rename
    try:
        try:
            packer.pack(time.time(), lambda data: [], gc=False)
        except OSError:
            pass
    finally:
        os.rename = real_rename
    try:
        packer.close()
    except Exception:  # noqa: BLE001
        pass

    meta = {
        "workdir": workdir,
        "base_fs": bp,
        "changes_fs": cp,
        "base_bytes": os.path.getsize(bp),
        "pad_count": pad_count,
        "oid_a": oid_a.hex(),
        "oid_b": oid_b.hex(),
        "oid_anchor": oid_anchor.hex(),
        "oid_new": oid_new.hex(),
    }
    with open(os.path.join(workdir, "meta.json"), "w") as handle:
        json.dump(meta, handle, indent=2)
    return meta


def _query_normal(conn, include_pads=True, layered=True):
    root = conn.root()
    case = root.get("case") if layered else None
    values = {
        "docA_attr": root["docA"].attr,
        "docA_supplement": getattr(root["docA"], "supplement", None),
        "docB_attr": root["docB"].attr,
        "case_target_attr": case.target.attr if case is not None else None,
        "docA_ref_attr": root["docA"].ref.attr,
        "anchor_attr": root["anchor"].attr,
    }
    pad_bytes = 0
    if include_pads:
        for index in range(0, 400, 17):
            pad_bytes += len(root["pad%06d" % index].data)
    values["sampled_pad_bytes"] = pad_bytes
    return values


def measure_view(workdir):
    from ZODB.OverlayRecovery import open_recovery_view
    meta = json.load(open(os.path.join(workdir, "meta.json")))
    bp, cp = paths(workdir)
    started = time.perf_counter()
    view = open_recovery_view(bp, cp, mode="copy")
    open_ms = (time.perf_counter() - started) * 1000
    conn = view.open()
    started_q = time.perf_counter()
    values = _query_normal(conn, layered=True)
    query_ms = (time.perf_counter() - started_q) * 1000
    classifications = {
        "docA": view.classify(bytes.fromhex(meta["oid_a"])),
        "docB": view.classify(bytes.fromhex(meta["oid_b"])),
        "anchor": view.classify(bytes.fromhex(meta["oid_anchor"])),
        "new": view.classify(bytes.fromhex(meta["oid_new"])),
    }
    conn.close()
    report_elapsed = view.report.elapsed * 1000
    unfinished = len(view.report.unfinished)
    view.close()
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return {
        "open_ms": round(open_ms, 2),
        "report_open_ms": round(report_elapsed, 2),
        "query_ms": round(query_ms, 2),
        "rss_max": rss,
        "rss_unit": "bytes" if sys.platform == "darwin" else "kb",
        "values": values,
        "classifications": classifications,
        "unfinished_writes": unfinished,
    }


def measure_base(workdir):
    from ZODB import DB
    from ZODB.FileStorage import FileStorage
    bp, _cp = paths(workdir)
    storage = FileStorage(bp, read_only=True)
    db = DB(storage)
    conn = db.open()
    values = _query_normal(conn, layered=False)
    conn.close()
    db.close()
    storage.close()
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return {"rss_max": rss,
            "rss_unit": "bytes" if sys.platform == "darwin" else "kb",
            "values": values}


def measure_cold_scan(workdir):
    from ZODB.FileStorage import FileStorage
    bp, _cp = paths(workdir)
    index = bp + ".index"
    backup = index + ".benchbak"
    if os.path.exists(index):
        shutil.copyfile(index, backup)
        os.remove(index)
    try:
        started = time.perf_counter()
        storage = FileStorage(bp, read_only=True)
        elapsed_ms = (time.perf_counter() - started) * 1000
        count = len(storage._index)
        storage.close()
    finally:
        if os.path.exists(backup):
            shutil.move(backup, index)
    return {"cold_scan_ms": round(elapsed_ms, 2), "objects": count}


def _run_child(command, workdir):
    import subprocess
    proc = subprocess.run(
        [sys.executable, os.path.abspath(__file__), command, workdir],
        capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError("bench child %s failed (%d): %s"
                           % (command, proc.returncode, proc.stderr[-2000:]))
    stdout = proc.stdout.strip()
    try:
        return json.loads(stdout)
    except json.JSONDecodeError:
        start, end = stdout.find("{"), stdout.rfind("}")
        if start >= 0 and end > start:
            return json.loads(stdout[start:end + 1])
        raise RuntimeError("bench child %s produced no JSON: stdout=%r "
                           "stderr=%s" % (command, stdout[-500:],
                                          proc.stderr[-2000:]))


def run_all(workdir, mb=32):
    build_scene(workdir, mb)
    # Separate processes so ru_maxrss peaks are independent and the RSS
    # delta reflects the recovery view rather than one process's high mark.
    base = _run_child("base", workdir)
    view = _run_child("view", workdir)
    cold = measure_cold_scan(workdir)
    if view["rss_unit"] == "kb":
        delta_bytes = (view["rss_max"] - base["rss_max"]) * 1024
    else:
        delta_bytes = view["rss_max"] - base["rss_max"]
    budget_bytes = 10 * 1024 * 1024
    result = {
        "workdir": workdir,
        "mb": mb,
        "base_bytes": os.path.getsize(paths(workdir)[0]),
        "base_rss_max": base["rss_max"],
        "view_rss_max": view["rss_max"],
        "rss_delta_bytes": delta_bytes,
        "rss_budget_bytes": budget_bytes,
        "rss_within_budget": delta_bytes < budget_bytes,
        "recovery_open_ms": view["open_ms"],
        "cold_scan_ms": cold["cold_scan_ms"],
        "recovery_budget_ms": 2000.0,
        "time_within_budget": view["open_ms"] < 2000.0
        and cold["cold_scan_ms"] < 2000.0,
        "view": view,
        "cold": cold,
        "base_values": base["values"],
        "checks": {
            "confirmed_override": view["values"]["docA_attr"] == "CONFIRMED_A",
            "confirmed_supplement":
                view["values"]["docA_supplement"] == "已确认补录",
            "concurrent_commit": view["values"]["docB_attr"] == "CONCURRENT_B",
            "cross_layer_reference":
                view["values"]["case_target_attr"] == "CONFIRMED_A",
            "base_inheritance":
                view["values"]["docA_ref_attr"] == "BASE_ANCHOR"
                and view["values"]["anchor_attr"] == "BASE_ANCHOR",
            "classify_confirmed":
                view["classifications"]["docA"] == "confirmed_overlay",
            "classify_base":
                view["classifications"]["anchor"] == "base_inherited",
            "classify_unfinished":
                view["classifications"]["new"] == "unfinished_write",
            "unfinished_reported": view["unfinished_writes"] >= 1,
        },
    }
    result["all_checks_passed"] = all(result["checks"].values())
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if (result["all_checks_passed"] and result["rss_within_budget"]
                 and result["time_within_budget"]) else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    command = argv[0] if argv else "all"
    if command == "build":
        meta = build_scene(argv[1], int(argv[2]) if len(argv) > 2 else 32)
        print(json.dumps(meta, ensure_ascii=False, indent=2))
    elif command == "view":
        print(json.dumps(measure_view(argv[1]), ensure_ascii=False, indent=2))
    elif command == "base":
        print(json.dumps(measure_base(argv[1]), ensure_ascii=False, indent=2))
    elif command == "cold":
        print(json.dumps(measure_cold_scan(argv[1]), ensure_ascii=False,
                         indent=2))
    elif command == "all":
        return run_all(argv[1], int(argv[2]) if len(argv) > 2 else 32)
    else:
        print("unknown command %r" % command, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
