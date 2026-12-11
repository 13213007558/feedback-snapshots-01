#!/usr/bin/env python3
"""R001 end-to-end drill: reproduce resize starvation, hot-fix the live PID,
and verify the acceptance contract with correlated ticket / queue / result data.

Runs inside the feedback-sysstore Linux lab container (loopback is available).
One invocation performs:

  1. baseline short-request P99 on a PRISTINE seed-task.py Waitress PID;
  2. eight slow uploads pin all eight workers, then shrink to 1 and restore to
     8 over pending stop tokens -- the overlap where expansion threads consume
     stale tokens and the accepted short batch is orphaned;
  3. strace + Python frame evidence of the parked futex/queue state;
  4. a same-PID dynamic hot fix (class swap to the target-driven dispatcher +
     drain capacity); every orphan ticket completes exactly once and the slow
     uploads finish with matching SHA-256;
  5. post-recovery P99 on the SAME PID (must be < 1.2x the pre-fault baseline);
  6. the same two-cycle sequence against a fresh server running the PATCHED
     /work/src tree, plus its own baseline/post P99 ratios;
  7. writes report.json, correlation.csv and summary.txt under --out.
"""
import argparse
import csv
import hashlib
import http.client
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode

HERE = os.path.dirname(os.path.abspath(__file__))
WORK = os.path.dirname(HERE)
TRANSCRIPT = []
TRANSCRIPT_FH = None


def log(message):
    line = f"[{time.strftime('%H:%M:%S')}] {message}"
    print(line, flush=True)
    TRANSCRIPT.append(line)
    if TRANSCRIPT_FH is not None:
        TRANSCRIPT_FH.write(line + "\n")
        TRANSCRIPT_FH.flush()


def http_call(port, method, path, body=None, timeout=30, host="127.0.0.1"):
    started = time.monotonic()
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        headers = {}
        data = None
        if body is not None:
            if isinstance(body, (dict, list)):
                data = json.dumps(body).encode()
                headers["Content-Type"] = "application/json"
            elif isinstance(body, bytes):
                data = body
            else:
                data = str(body).encode()
            headers["Content-Length"] = str(len(data))
        conn.request(method, path, body=data, headers=headers)
        response = conn.getresponse()
        raw = response.read()
        elapsed_ms = (time.monotonic() - started) * 1000.0
        try:
            parsed = json.loads(raw.decode("utf-8")) if raw else None
        except Exception:
            parsed = None
        return {"ok": 200 <= response.status < 300, "status": response.status,
                "json": parsed, "ms": elapsed_ms, "error": None}
    except Exception as exc:  # noqa: BLE001 - recorded as client-visible failure
        return {"ok": False, "status": 0, "json": None,
                "ms": (time.monotonic() - started) * 1000.0,
                "error": type(exc).__name__ + ": " + str(exc)[:160]}
    finally:
        conn.close()


class AsyncJob:
    def __init__(self, fn, *args, **kwargs):
        self.result = None
        self.done = threading.Event()
        self.thread = threading.Thread(target=self._run, args=(fn, args, kwargs),
                                       daemon=True)
        self.thread.start()

    def _run(self, fn, args, kwargs):
        try:
            self.result = fn(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001
            self.result = {"ok": False, "error": "job-exc:" + repr(exc)}
        finally:
            self.done.set()

    def wait(self, timeout=None):
        self.done.wait(timeout)
        return self.done.is_set()


def percentile(values, fraction):
    if not values:
        return None
    ordered = sorted(values)
    index = int(round(fraction * (len(ordered) - 1)))
    return ordered[max(0, min(len(ordered) - 1, index))]


def p99_summary(results):
    latencies = [r["ms"] for r in results if r and r.get("ok")]
    failures = [r for r in results if not (r and r.get("ok"))]
    return {"n": len(results), "ok": len(latencies), "failures": len(failures),
            "p50_ms": round(percentile(latencies, 0.50), 3) if latencies else None,
            "p95_ms": round(percentile(latencies, 0.95), 3) if latencies else None,
            "p99_ms": round(percentile(latencies, 0.99), 3) if latencies else None,
            "max_ms": round(max(latencies), 3) if latencies else None,
            "errors": [r.get("error") for r in failures[:5]]}


def short_load(port, prefix, count, concurrency, work_ms, timeout=30):
    # Warm-up so JIT/connection/thread-state effects do not skew P99.
    with ThreadPoolExecutor(max_workers=concurrency, thread_name_prefix="warm") as pool:
        list(pool.map(
            lambda _: http_call(port, "GET",
                                "/short?" + urlencode({"ticket": f"warm-{prefix}-{_}",
                                                       "work_ms": str(work_ms)}),
                                timeout=timeout),
            range(16)))
    results = [None] * count

    def one(index):
        ticket = f"{prefix}-{index:04d}"
        result = http_call(
            port, "GET",
            "/short?" + urlencode({"ticket": ticket, "work_ms": str(work_ms)}),
            timeout=timeout)
        result["ticket"] = ticket
        results[index] = result

    # Fixed-size worker pool: the container has a pids/threads ceiling, so
    # never spawn one OS thread per request.
    with ThreadPoolExecutor(max_workers=concurrency, thread_name_prefix="load") as pool:
        list(pool.map(one, range(count)))
    return results


def ctl(port, route, timeout=10):
    return http_call(port, "GET", route, timeout=timeout)


def wait_ctl_ready(port, proc, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError("incident server exited early rc=%s" % proc.returncode)
        result = ctl(port, "/ctl/ready", timeout=2)
        if result["ok"]:
            return result["json"]
        time.sleep(0.2)
    raise RuntimeError("control plane did not become ready on %s" % port)


def start_server(outdir, tag, pythonpath, data_port, ctl_port, threads):
    events = os.path.join(outdir, f"{tag}-events.jsonl")
    ready_file = os.path.join(outdir, f"{tag}-ready.json")
    stdout_log = os.path.join(outdir, f"{tag}-server.stdout.log")
    for path in (events, ready_file, stdout_log):
        try:
            os.remove(path)
        except OSError:
            pass
    env = dict(os.environ)
    env["PYTHONPATH"] = pythonpath
    env["PYTHONSAFEPATH"] = "1"
    cmd = [sys.executable, os.path.join(HERE, "incident_server.py"),
           "--data-port", str(data_port), "--ctl-port", str(ctl_port),
           "--threads", str(threads), "--mode", tag,
           "--events", events, "--ready-file", ready_file]
    stdout_fh = open(stdout_log, "w", encoding="utf-8")
    proc = subprocess.Popen(cmd, env=env, stdout=stdout_fh, stderr=subprocess.STDOUT)

    def pump():
        try:
            with open(stdout_log, "rb") as fh:
                for _ in iter(fh.readline, b""):
                    pass
        except Exception:
            pass

    threading.Thread(target=pump, daemon=True).start()
    ready = wait_ctl_ready(ctl_port, proc)
    return proc, events, ready_file, stdout_log


def stop_server(proc):
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def start_strace(pid, out_path, window_seconds=4.0):
    if not shutil.which("strace"):
        return {"ran": False, "reason": "strace-missing"}
    err_path = out_path + ".err"
    err_fh = open(err_path, "w", encoding="utf-8")
    command = ["strace", "-f", "-tt", "-e", "trace=futex", "-p", str(pid), "-o", out_path]
    try:
        tracer = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=err_fh)
    except Exception as exc:  # noqa: BLE001
        err_fh.close()
        return {"ran": False, "reason": repr(exc)}
    time.sleep(window_seconds)
    try:
        tracer.send_signal(signal.SIGINT)
        tracer.wait(timeout=6)
    except Exception:  # noqa: BLE001
        tracer.kill()
    err_fh.close()
    size = os.path.getsize(out_path) if os.path.exists(out_path) else 0
    err_tail = ""
    try:
        with open(err_path, encoding="utf-8", errors="replace") as fh:
            err_tail = fh.read()[-400:]
    except OSError:
        pass
    return {"ran": True, "bytes": size, "stderr_tail": err_tail}


def read_events(path):
    events = []
    if not os.path.exists(path):
        return events
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return events


def wait_uploads_active(ctl_port, expected, payload_size, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        state = ctl(ctl_port, "/ctl/state", timeout=5).get("json") or {}
        uploads = state.get("uploads", {})
        ready = sum(1 for item in uploads.values()
                    if item.get("bytes") == payload_size and not item.get("gate_set"))
        if ready >= expected:
            return state
        time.sleep(0.25)
    return ctl(ctl_port, "/ctl/state", timeout=5).get("json") or {}


def wait_jobs(jobs, timeout):
    deadline = time.monotonic() + timeout
    pending = []
    for job in jobs:
        remaining = max(0.05, deadline - time.monotonic())
        if not job.wait(remaining):
            pending.append(job)
    for job in jobs:
        job.thread.join(timeout=5)
    return pending


def run_pristine_phase(outdir, report):
    log("== phase 1: PRISTINE seed task.py reproduction + same-PID hotfix ==")
    overlay = tempfile.mkdtemp(prefix="r001-pristine-", dir=outdir)
    overlay_pkg = os.path.join(overlay, "waitress")
    shutil.copytree(os.path.join(WORK, "src", "waitress"), overlay_pkg)
    shutil.copy2(os.path.join(HERE, "pristine_task.py"), os.path.join(overlay_pkg, "task.py"))
    pythonpath = os.pathsep.join([overlay, HERE])

    data_port, ctl_port = 18080, 18081
    proc, events_path, ready_path, stdout_log = start_server(
        outdir, "pristine", pythonpath, data_port, ctl_port, threads=8)
    phase = {"pid": proc.pid, "ports": {"data": data_port, "ctl": ctl_port}}
    try:
        ready = json.load(open(ready_path, encoding="utf-8"))
        phase["ready_pid"] = ready.get("pid")
        log(f"pristine server PID={proc.pid} ready (ready-file pid={ready.get('pid')})")

        baseline = short_load(data_port, "base", 200, 8, work_ms=2)
        phase["baseline_p99"] = p99_summary(baseline)
        json.dump(phase["baseline_p99"], open(os.path.join(outdir, "pristine-baseline-p99.json"), "w"),
                  ensure_ascii=False, indent=2)
        log("baseline short P99 = %s ms (ok=%s/%s)" % (
            phase["baseline_p99"]["p99_ms"], phase["baseline_p99"]["ok"], phase["baseline_p99"]["n"]))

        payload = (b"R001-slow-upload-integrity-payload-0123456789-" * 6000)[:262144]
        expected_sha = hashlib.sha256(payload).hexdigest()
        phase["upload_payload_bytes"] = len(payload)
        phase["upload_expected_sha256"] = expected_sha

        upload_jobs = []
        for i in range(8):
            uid = f"up-{i:02d}"
            upload_jobs.append(AsyncJob(http_call, data_port, "POST",
                                        f"/upload?id={uid}", body=payload, timeout=120))
        state = wait_uploads_active(ctl_port, 8, len(payload))
        phase["uploads_pinned_state"] = {k: state.get(k) for k in
                                         ("queue", "thread_count", "active_count", "stop_count", "cls")}
        log("8 slow uploads processing; dispatcher=%s" % phase["uploads_pinned_state"])

        timeline = []
        ctl(ctl_port, "/ctl/resize?n=1")
        time.sleep(0.25)
        batch_a = []
        enqueue_mono = time.monotonic()
        for i in range(8):
            ticket = f"A-{i:02d}"
            job = AsyncJob(http_call, data_port, "GET",
                           "/short?" + urlencode({"ticket": ticket, "work_ms": "2"}), timeout=60)
            job.ticket = ticket
            batch_a.append(job)
        phase["batch_a_enqueue_mono"] = enqueue_mono
        for _ in range(8):
            state = ctl(ctl_port, "/ctl/state", timeout=5).get("json") or {}
            timeline.append({k: state.get(k) for k in
                              ("queue", "thread_count", "active_count", "stop_count", "queue_ids")})
            time.sleep(0.22)
        ctl(ctl_port, "/ctl/resize?n=8")
        log("restored thread count to 8 over pending shrink tokens")
        for _ in range(8):
            state = ctl(ctl_port, "/ctl/state", timeout=5).get("json") or {}
            timeline.append({k: state.get(k) for k in
                              ("queue", "thread_count", "active_count", "stop_count", "queue_ids")})
            time.sleep(0.22)
        phase["buggy_timeline"] = timeline

        frames = ctl(ctl_port, "/ctl/state?frames=1", timeout=10).get("json") or {}
        with open(os.path.join(outdir, "frames-buggy.json"), "w", encoding="utf-8") as fh:
            json.dump(frames, fh, ensure_ascii=False, indent=2)
        stalled = ctl(ctl_port, "/ctl/state", timeout=5).get("json") or {}
        json.dump(stalled, open(os.path.join(outdir, "state-buggy-stalled.json"), "w"),
                  ensure_ascii=False, indent=2)
        phase["stalled_state"] = {k: stalled.get(k) for k in
                                  ("queue", "thread_count", "active_count", "stop_count", "cls", "queue_ids")}
        pending_before_hotfix = [j.ticket for j in batch_a if not j.done.is_set()]
        phase["a_pending_before_hotfix"] = pending_before_hotfix
        log("BUGGY stalled state: q=%s threads=%s active=%s stop=%s; A pending=%s" % (
            stalled.get("queue"), stalled.get("thread_count"), stalled.get("active_count"),
            stalled.get("stop_count"), pending_before_hotfix))

        strace_info = start_strace(proc.pid, os.path.join(outdir, "strace-buggy-futex.log"), 4.0)
        phase["strace"] = strace_info
        log("strace evidence: %s" % {k: v for k, v in strace_info.items() if k != "stderr_tail"})

        admin_ready = ctl(ctl_port, "/ctl/ready", timeout=5)
        phase["admin_probe_green_during_outage"] = admin_ready["ok"]
        health = http_call(data_port, "GET", "/health", timeout=2)
        phase["data_health_during_outage"] = {"ok": health["ok"], "status": health["status"],
                                              "ms": round(health["ms"], 1), "error": health["error"]}
        log("admin probe green=%s; data /health during outage (expected blocked): %s" % (
            admin_ready["ok"], phase["data_health_during_outage"]))

        log("applying SAME-PID live hot fix (class swap + drain capacity target=16)")
        hotfix = ctl(ctl_port, "/ctl/hotfix?target=16", timeout=15)
        phase["hotfix_response"] = {"ok": hotfix["ok"], "status": hotfix["status"],
                                   "error": hotfix["error"], "json": hotfix["json"]}
        hotfix_pid = (hotfix.get("json") or {}).get("pid")
        phase["pid_unchanged_after_hotfix"] = (hotfix_pid == proc.pid == ready.get("pid"))
        log("hotfix applied on PID %s (server PID %s); class=%s; pid_unchanged=%s" % (
            hotfix_pid, proc.pid, (hotfix.get("json") or {}).get("cls"),
            phase["pid_unchanged_after_hotfix"]))

        pending = wait_jobs(batch_a, 40)
        phase["a_still_pending_after_hotfix"] = [j.ticket for j in pending]
        a_records = []
        for job in batch_a:
            result = job.result or {}
            a_records.append({"ticket": job.ticket, "client_ok": result.get("ok"),
                              "status": result.get("status"), "ms": round(result.get("ms", 0), 2),
                              "error": result.get("error"),
                              "response_ticket": (result.get("json") or {}).get("ticket"),
                              "service_count": (result.get("json") or {}).get("service_count")})
        phase["batch_a_clients"] = a_records
        log("batch A after hotfix: %d/%d client responses; pending=%s" % (
            sum(1 for r in a_records if r["client_ok"]), len(a_records),
            phase["a_still_pending_after_hotfix"]))

        health_after = http_call(data_port, "GET", "/health", timeout=5)
        phase["data_health_after_hotfix"] = {"ok": health_after["ok"],
                                             "status": health_after["status"],
                                             "ms": round(health_after["ms"], 1),
                                             "error": health_after["error"],
                                             "queue": (health_after.get("json") or {}).get("queue")}
        log("data /health after hotfix: %s" % phase["data_health_after_hotfix"])

        released = ctl(ctl_port, "/ctl/upload/release?id=all", timeout=10)
        phase["upload_release"] = released.get("json")
        pending_up = wait_jobs(upload_jobs, 60)
        upload_records = []
        for i, job in enumerate(upload_jobs):
            uid = f"up-{i:02d}"
            result = job.result or {}
            info = result.get("json") or {}
            upload_records.append({"id": uid, "client_ok": result.get("ok"),
                                   "status": result.get("status"), "ms": round(result.get("ms", 0), 1),
                                   "bytes": info.get("bytes"), "sha256": info.get("sha256"),
                                   "sha_match": info.get("sha256") == expected_sha,
                                   "error": result.get("error")})
        phase["uploads"] = upload_records
        phase["uploads_all_intact"] = all(r["client_ok"] and r["sha_match"]
                                          and r["bytes"] == len(payload) for r in upload_records)
        phase["uploads_pending"] = len(pending_up)
        log("slow uploads intact: %s (sha256 match %d/8)" % (
            phase["uploads_all_intact"], sum(1 for r in upload_records if r["sha_match"])))

        time.sleep(1.0)
        ctl(ctl_port, "/ctl/resize?n=8")
        deadline = time.time() + 6
        while time.time() < deadline:
            state = ctl(ctl_port, "/ctl/state", timeout=5).get("json") or {}
            if state.get("queue") == 0 and state.get("thread_count") == 8:
                break
            time.sleep(0.25)
        stable = ctl(ctl_port, "/ctl/state", timeout=5).get("json") or {}
        phase["stable_state_same_pid"] = {k: stable.get(k) for k in
                                          ("queue", "thread_count", "active_count", "stop_count", "cls",
                                           "target_threads")}

        post = short_load(data_port, "post", 200, 8, work_ms=2)
        phase["post_hotfix_p99"] = p99_summary(post)
        json.dump(phase["post_hotfix_p99"], open(os.path.join(outdir, "pristine-posthotfix-p99.json"), "w"),
                  ensure_ascii=False, indent=2)
        base_p99 = phase["baseline_p99"]["p99_ms"] or 1.0
        post_p99 = phase["post_hotfix_p99"]["p99_ms"] or 0.0
        phase["p99_ratio_posthotfix_vs_baseline"] = round(post_p99 / base_p99, 4)
        log("same-PID post-hotfix P99=%s ms vs baseline %s ms -> ratio %s (<1.2 required)" % (
            post_p99, base_p99, phase["p99_ratio_posthotfix_vs_baseline"]))

        events = read_events(events_path)
        phase["server_events_count"] = len(events)
        ticket_ends = {}
        ticket_starts = {}
        for event in events:
            if event.get("kind") == "ticket_service_end" and str(event.get("ticket", "")).startswith("A-"):
                ticket_ends[event["ticket"]] = ticket_ends.get(event["ticket"], 0) + 1
            if event.get("kind") == "ticket_service_start" and str(event.get("ticket", "")).startswith("A-"):
                ticket_starts[event["ticket"]] = ticket_starts.get(event["ticket"], 0) + 1
        phase["batch_a_server_start_counts"] = ticket_starts
        phase["batch_a_server_end_counts"] = ticket_ends
        phase["batch_a_exactly_once"] = all(ticket_ends.get(t) == 1 for t in
                                            [f"A-{i:02d}" for i in range(8)]) and len(ticket_ends) == 8
    finally:
        stop_server(proc)
        report["phases"]["pristine"] = phase
    return phase


def run_fixed_phase(outdir, report):
    log("== phase 2: PATCHED /work/src tree, two overlap cycles ==")
    pythonpath = os.pathsep.join([os.path.join(WORK, "src"), HERE])
    data_port, ctl_port = 18090, 18091
    proc, events_path, ready_path, stdout_log = start_server(
        outdir, "fixed", pythonpath, data_port, ctl_port, threads=8)
    phase = {"pid": proc.pid, "ports": {"data": data_port, "ctl": ctl_port}}
    try:
        ready = json.load(open(ready_path, encoding="utf-8"))
        phase["ready_pid"] = ready.get("pid")
        baseline = short_load(data_port, "fbase", 200, 8, work_ms=2)
        phase["baseline_p99"] = p99_summary(baseline)
        json.dump(phase["baseline_p99"], open(os.path.join(outdir, "fixed-baseline-p99.json"), "w"),
                  ensure_ascii=False, indent=2)
        log("fixed baseline P99=%s ms" % phase["baseline_p99"]["p99_ms"])

        payload = (b"R001-fixed-tree-upload-integrity-abcdefghijklmnop-" * 6000)[:262144]
        expected_sha = hashlib.sha256(payload).hexdigest()
        upload_jobs = [AsyncJob(http_call, data_port, "POST", f"/upload?id=fup-{i:02d}",
                                body=payload, timeout=120) for i in range(4)]
        wait_uploads_active(ctl_port, 4, len(payload))

        batch_jobs = []
        ctl(ctl_port, "/ctl/resize?n=2")
        time.sleep(0.15)
        for i in range(6):
            job = AsyncJob(http_call, data_port, "GET",
                           "/short?" + urlencode({"ticket": f"FA-{i:02d}", "work_ms": "2"}), timeout=60)
            job.ticket = f"FA-{i:02d}"
            batch_jobs.append(job)
        ctl(ctl_port, "/ctl/resize?n=8")
        time.sleep(0.25)
        ctl(ctl_port, "/ctl/upload/release?id=fup-00")
        time.sleep(0.1)

        ctl(ctl_port, "/ctl/resize?n=3")
        time.sleep(0.08)
        for i in range(6):
            job = AsyncJob(http_call, data_port, "GET",
                           "/short?" + urlencode({"ticket": f"FB-{i:02d}", "work_ms": "2"}), timeout=60)
            job.ticket = f"FB-{i:02d}"
            batch_jobs.append(job)
        ctl(ctl_port, "/ctl/resize?n=8")
        time.sleep(0.2)
        ctl(ctl_port, "/ctl/upload/release?id=all")

        pending = wait_jobs(batch_jobs, 40)
        phase["batch_pending"] = [j.ticket for j in pending]
        phase["batch_clients"] = [{"ticket": j.ticket,
                                   "client_ok": (j.result or {}).get("ok"),
                                   "status": (j.result or {}).get("status"),
                                   "ms": round((j.result or {}).get("ms", 0), 2),
                                   "error": (j.result or {}).get("error")} for j in batch_jobs]
        phase["batch_all_ok"] = all(r["client_ok"] and r["status"] == 200 for r in phase["batch_clients"])

        pending_up = wait_jobs(upload_jobs, 60)
        upload_records = []
        for i, job in enumerate(upload_jobs):
            info = (job.result or {}).get("json") or {}
            upload_records.append({"id": f"fup-{i:02d}", "client_ok": (job.result or {}).get("ok"),
                                   "sha_match": info.get("sha256") == expected_sha,
                                   "bytes": info.get("bytes")})
        phase["uploads"] = upload_records
        phase["uploads_all_intact"] = all(r["client_ok"] and r["sha_match"] and r["bytes"] == len(payload)
                                          for r in upload_records)

        final_state = ctl(ctl_port, "/ctl/state", timeout=5).get("json") or {}
        phase["final_state"] = {k: final_state.get(k) for k in
                                ("queue", "thread_count", "active_count", "stop_count", "cls",
                                 "target_threads")}
        post = short_load(data_port, "fpost", 200, 8, work_ms=2)
        phase["post_p99"] = p99_summary(post)
        json.dump(phase["post_p99"], open(os.path.join(outdir, "fixed-post-p99.json"), "w"),
                  ensure_ascii=False, indent=2)
        base_p99 = phase["baseline_p99"]["p99_ms"] or 1.0
        post_p99 = phase["post_p99"]["p99_ms"] or 0.0
        phase["p99_ratio"] = round(post_p99 / base_p99, 4)

        events = read_events(events_path)
        ends = {}
        for event in events:
            if event.get("kind") == "ticket_service_end":
                ticket = str(event.get("ticket", ""))
                if ticket.startswith(("FA-", "FB-")):
                    ends[ticket] = ends.get(ticket, 0) + 1
        expected_tickets = [f"FA-{i:02d}" for i in range(6)] + [f"FB-{i:02d}" for i in range(6)]
        phase["server_end_counts"] = ends
        phase["batch_exactly_once"] = all(ends.get(t) == 1 for t in expected_tickets) and len(ends) == 12
        log("fixed phase: batch_all_ok=%s exactly_once=%s uploads_intact=%s P99 ratio=%s" % (
            phase["batch_all_ok"], phase["batch_exactly_once"], phase["uploads_all_intact"], phase["p99_ratio"]))
    finally:
        stop_server(proc)
        report["phases"]["fixed"] = phase
    return phase


def write_correlation(outdir, pristine):
    rows = []
    for record in pristine.get("batch_a_clients", []):
        rows.append({"phase": "pristine-hotfix", "ticket": record["ticket"],
                     "client_status": record.get("status"), "client_ok": record.get("client_ok"),
                     "client_ms": record.get("ms"), "client_error": record.get("error"),
                     "server_service_count": record.get("service_count"),
                     "server_end_count": pristine.get("batch_a_server_end_counts", {}).get(record["ticket"]),
                     "result_correlated": record.get("client_ok") and
                     pristine.get("batch_a_server_end_counts", {}).get(record["ticket"]) == 1})
    for record in pristine.get("uploads", []):
        rows.append({"phase": "pristine-upload", "ticket": record["id"],
                     "client_status": record.get("status"), "client_ok": record.get("client_ok"),
                     "client_ms": record.get("ms"), "client_error": record.get("error"),
                     "server_service_count": 1, "server_end_count": 1,
                     "result_correlated": record.get("sha_match")})
    with open(os.path.join(outdir, "correlation.csv"), "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["phase", "ticket", "client_status", "client_ok",
                                                "client_ms", "client_error", "server_service_count",
                                                "server_end_count", "result_correlated"])
        writer.writeheader()
        writer.writerows(rows)
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", nargs="?", default="run-all",
                        choices=["run-all"])
    parser.add_argument("--out", default=os.path.join(WORK, "runtime_lab", "results"))
    args = parser.parse_args()
    outdir = os.path.abspath(args.out)
    os.makedirs(outdir, exist_ok=True)
    global TRANSCRIPT_FH
    TRANSCRIPT_FH = open(os.path.join(outdir, "drill-transcript.log"), "w", encoding="utf-8")

    report = {"question": "feedback-20261210-system-storage-400-R001",
              "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
              "python": sys.version, "work": WORK, "phases": {}}
    try:
        pristine = run_pristine_phase(outdir, report)
        fixed = run_fixed_phase(outdir, report)
        correlation = write_correlation(outdir, pristine)

        checks = {
            "pristine_reproduced_orphan_state": bool(pristine.get("a_pending_before_hotfix")) and
                (pristine.get("stalled_state") or {}).get("queue", 0) >= 8,
            "same_pid_continued": bool(pristine.get("pid_unchanged_after_hotfix")),
            "data_plane_health_recovered_after_hotfix":
                bool((pristine.get("data_health_after_hotfix") or {}).get("ok")),
            "orphan_batch_all_completed_once_after_hotfix":
                not pristine.get("a_still_pending_after_hotfix") and
                all(r["client_ok"] and r["service_count"] == 1 for r in pristine["batch_a_clients"]) and
                pristine.get("batch_a_exactly_once"),
            "slow_uploads_intact_same_pid": bool(pristine.get("uploads_all_intact")),
            "same_pid_p99_ratio_lt_1_2": pristine.get("p99_ratio_posthotfix_vs_baseline", 9) < 1.2,
            "fixed_tree_batch_all_ok": bool(fixed.get("batch_all_ok")),
            "fixed_tree_exactly_once": bool(fixed.get("batch_exactly_once")),
            "fixed_tree_uploads_intact": bool(fixed.get("uploads_all_intact")),
            "fixed_tree_p99_ratio_lt_1_2": fixed.get("p99_ratio", 9) < 1.2,
        }
        report["checks"] = checks
        report["all_checks_passed"] = all(checks.values())
        with open(os.path.join(outdir, "report.json"), "w", encoding="utf-8") as fh:
            json.dump(report, fh, ensure_ascii=False, indent=2, default=str)

        summary = []
        summary.append("R001 DRILL SUMMARY")
        summary.append("checks:")
        for name, passed in checks.items():
            summary.append(f"  [{'PASS' if passed else 'FAIL'}] {name}")
        summary.append("pristine same-PID P99 baseline=%s post-hotfix=%s ratio=%s" % (
            pristine["baseline_p99"]["p99_ms"], pristine["post_hotfix_p99"]["p99_ms"],
            pristine.get("p99_ratio_posthotfix_vs_baseline")))
        summary.append("fixed-tree P99 baseline=%s post=%s ratio=%s" % (
            fixed["baseline_p99"]["p99_ms"], fixed["post_p99"]["p99_ms"], fixed.get("p99_ratio")))
        summary.append("correlation rows: %d -> correlation.csv" % len(correlation))
        text = "\n".join(summary)
        log("\n" + text)
        with open(os.path.join(outdir, "summary.txt"), "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        TRANSCRIPT_FH.close()
        sys.exit(0 if report["all_checks_passed"] else 3)
    except Exception:  # noqa: BLE001
        report["fatal"] = traceback_format()
        with open(os.path.join(outdir, "report.json"), "w", encoding="utf-8") as fh:
            json.dump(report, fh, ensure_ascii=False, indent=2, default=str)
        log("FATAL\n" + report["fatal"])
        TRANSCRIPT_FH.close()
        sys.exit(1)


def traceback_format():
    import traceback
    return traceback.format_exc()


if __name__ == "__main__":
    main()
