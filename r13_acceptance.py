#!/usr/bin/env python3
"""R13 acceptance scenario: online boundary of gunicorn header limits.

Runs one real gunicorn (gthread, 1 worker, 64 threads) inside the Linux lab
container and exercises the exact acceptance from FB-20261209-SS-R13:

  * 16 connections trickle a large header (24 KiB) that is legal under the
    initial permissive allowance (32768) but above the new calibrated limit
    (16384).  Every request starts before the cutover and must be judged by
    the generation captured at its start -> all 16 answer 200.
  * A keep-alive connection that served a small request before the cutover
    sends, after SIGHUP + config rewrite, a 24 KiB header on the SAME socket.
    It must immediately see the new limit -> 431.  A 12 KiB header on that
    generation is still accepted (200) on a fresh connection.
  * A continuous stream of small requests during the whole load must have
    zero failures.
  * Extra RSS of the worker carrying the 16 slow headers must stay <= 8 MiB.

Prints R13_VERDICT JSON and exits 0 only when every check passes.
"""
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import http.client
from pathlib import Path

OLD_FIELD_SIZE = 32768      # the "pre-allowed" emergency allowance
NEW_FIELD_SIZE = 16384      # the new calibrated limit (still > 8190 default)
BIG_HEADER = 24000          # between NEW and OLD
MID_HEADER = 12000          # below NEW
SLOW_CONNS = 16
CHUNK = 256
SLOW_SECONDS = 8.0
SETTLE_AFTER_HUP = 0.8
RSS_LIMIT_KIB = 8 * 1024

WORK = Path(os.environ.get("R13_WORKDIR", f"/tmp/r13-{os.getpid()}"))
WORK.mkdir(parents=True, exist_ok=True)

APP_SRC = """
def application(environ, start_response):
    body = b"ok\\n"
    start_response("200 OK", [
        ("Content-Type", "text/plain"),
        ("Content-Length", str(len(body))),
    ])
    return [body]
"""


def find_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


PORT = find_free_port()
APP_FILE = WORK / "r13app.py"
APP_FILE.write_text(APP_SRC, encoding="utf-8")
CONF = WORK / "r13conf.py"
SERVER_LOG = WORK / "server.log"


def conf_text(field_size):
    return f"""# R13 cutover config (generation field_size={field_size})
bind = "127.0.0.1:{PORT}"
worker_class = "gthread"
workers = 1
threads = 64
keepalive = 30
timeout = 60
graceful_timeout = 60
pidfile = {str(WORK / "gunicorn.pid")!r}
control_socket_disable = True
accesslog = {str(WORK / "access.log")!r}
errorlog = {str(WORK / "error.log")!r}
loglevel = "debug"
limit_request_line = 8190
limit_request_fields = 100
limit_request_field_size = {field_size}
"""


def write_conf(field_size):
    tmp = CONF.with_name("r13conf.py.tmp")
    tmp.write_text(conf_text(field_size), encoding="utf-8")
    os.replace(tmp, CONF)


class Conn:
    def __init__(self, host, port, timeout=20):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buf = b""

    def sendall(self, data):
        self.sock.sendall(data)

    def _fill(self, need=None):
        while need is None or len(self.buf) < need:
            chunk = self.sock.recv(65536)
            if not chunk:
                return False
            self.buf += chunk
        return True

    def read_headers(self):
        while b"\r\n\r\n" not in self.buf:
            if not self._fill():
                break
        head, _, rest = self.buf.partition(b"\r\n\r\n")
        self.buf = rest
        lines = head.split(b"\r\n")
        status = int(lines[0].split()[1])
        headers = {}
        for line in lines[1:]:
            if b":" in line:
                k, v = line.split(b":", 1)
                headers[k.strip().lower().decode()] = v.strip().decode()
        return status, headers

    def read_body(self, headers):
        if "content-length" in headers:
            n = int(headers["content-length"])
            while len(self.buf) < n:
                if not self._fill():
                    break
            body, self.buf = self.buf[:n], self.buf[n:]
            return body
        # connection close / chunked: drain until EOF (our app sends plain)
        chunks = [self.buf]
        self.buf = b""
        try:
            while True:
                chunk = self.sock.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
        except socket.timeout:
            pass
        return b"".join(chunks)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def raw_request_head(header_size, path="/", method="GET", keepalive=True):
    conn_token = "keep-alive" if keepalive else "close"
    head = (
        f"{method} {path} HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{PORT}\r\n"
        f"Connection: {conn_token}\r\n"
        f"X-Trace-Data: {'A' * header_size}\r\n"
        f"\r\n"
    )
    return head.encode("ascii")


def one_shot(header_size=0, keepalive=False, timeout=20):
    c = Conn("127.0.0.1", PORT, timeout=timeout)
    try:
        c.sendall(raw_request_head(header_size, keepalive=keepalive))
        status, headers = c.read_headers()
        c.read_body(headers)
        return status
    finally:
        c.close()


def read_rss_kib(pid):
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except (OSError, ValueError):
        pass
    return None


def child_pids(master_pid):
    result = []
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        try:
            stat = (proc / "stat").read_text()
            # comm is wrapped in parentheses and may contain spaces
            rest = stat[stat.rfind(")") + 2:]
            ppid = int(rest.split()[1])
            if ppid == master_pid:
                result.append(int(proc.name))
        except (OSError, ValueError, IndexError):
            continue
    return result


def dump_server_log():
    try:
        print("=== gunicorn server log (tail) ===", flush=True)
        print(SERVER_LOG.read_text(errors="replace")[-6000:], flush=True)
        for name in ("error.log", "access.log"):
            path = WORK / name
            if path.exists():
                print(f"=== {name} (tail) ===", flush=True)
                print(path.read_text(errors="replace")[-3000:], flush=True)
    except Exception as exc:  # noqa: BLE001
        print(f"log dump failed: {exc!r}", flush=True)


def main():
    checks = []

    def record(name, ok, detail):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}", flush=True)

    write_conf(OLD_FIELD_SIZE)
    logf = open(SERVER_LOG, "wb")
    env = dict(os.environ)
    env["PYTHONPATH"] = "/work"
    proc = subprocess.Popen(
        [sys.executable, "-m", "gunicorn", "-c", str(CONF), "r13app:application"],
        cwd=str(WORK), stdout=logf, stderr=subprocess.STDOUT, env=env,
        preexec_fn=os.setsid,
    )
    master_pid = None
    try:
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            try:
                master_pid = int((WORK / "gunicorn.pid").read_text().strip())
                break
            except (OSError, ValueError):
                time.sleep(0.2)
        if master_pid is None:
            record("server_start", False, "pidfile never appeared")
            print("SERVER LOG:\n" + SERVER_LOG.read_text(errors="replace")[-4000:])
            return finish(1, checks, {})

        # wait for the listening port
        up = False
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", PORT), timeout=1):
                    up = True
                    break
            except OSError:
                time.sleep(0.2)
        record("server_start", up, f"master_pid={master_pid} port={PORT}")
        if not up:
            dump_server_log()
            return finish(1, checks, {})

        # Wait for the worker to actually serve an HTTP request (the listen
        # socket exists before the worker finishes booting on a slow mount).
        warm_status = None
        warm_deadline = time.monotonic() + 30
        while time.monotonic() < warm_deadline:
            try:
                warm_status = one_shot(0, keepalive=False, timeout=8)
                if warm_status == 200:
                    break
            except Exception as exc:  # noqa: BLE001
                warm_last = repr(exc)[:160]
                time.sleep(0.5)
        record("worker_http_ready", warm_status == 200,
               f"warm_status={warm_status} last_error={locals().get('warm_last')}")
        if warm_status != 200:
            dump_server_log()
            return finish(1, checks, {})
        time.sleep(0.5)

        workers_before = child_pids(master_pid)
        record("single_worker", len(workers_before) == 1, f"children={workers_before}")
        slow_worker_pid = workers_before[0] if workers_before else master_pid

        # The old long-lived probe connection P: request 1 (small) is sent
        # before the cutover and the SAME HTTPConnection is reused for the
        # post-cutover boundary request below.
        p_conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=15)
        try:
            print("P: sending pre-cutover keep-alive request", flush=True)
            _t = time.monotonic()
            p_conn.request("GET", "/before", headers={"Connection": "keep-alive"})
            r1 = p_conn.getresponse()
            body1 = r1.read()
            st1 = r1.status
            print(f"P: pre-cutover response {st1} in {time.monotonic() - _t:.2f}s", flush=True)
            record("old_conn_before_cutover", st1 == 200 and body1 == b"ok\n",
                   f"status={st1} body={body1!r}")
        except Exception as exc:  # noqa: BLE001
            record("old_conn_before_cutover", False, f"error={exc!r}")
            dump_server_log()
            raise

        # Baseline RSS of the worker that will carry the slow headers.
        rss_baseline = read_rss_kib(slow_worker_pid) or 0
        rss_peak = rss_baseline
        rss_stop = threading.Event()

        def rss_sampler():
            nonlocal rss_peak
            while not rss_stop.is_set():
                rss = read_rss_kib(slow_worker_pid)
                if rss is not None:
                    rss_peak = max(rss_peak, rss)
                time.sleep(0.1)

        sampler = threading.Thread(target=rss_sampler, daemon=True)
        sampler.start()

        # Continuous small-request load during the whole scenario.
        small_stats = {"sent": 0, "ok": 0, "fail": 0, "errors": []}
        small_stop = threading.Event()

        def small_loader():
            while not small_stop.is_set():
                try:
                    st = one_shot(0, keepalive=False, timeout=10)
                    small_stats["sent"] += 1
                    if st == 200:
                        small_stats["ok"] += 1
                    else:
                        small_stats["fail"] += 1
                        if len(small_stats["errors"]) < 5:
                            small_stats["errors"].append(f"status={st}")
                except Exception as exc:  # noqa: BLE001
                    small_stats["sent"] += 1
                    small_stats["fail"] += 1
                    if len(small_stats["errors"]) < 5:
                        small_stats["errors"].append(repr(exc)[:160])
                time.sleep(0.01)

        loader = threading.Thread(target=small_loader, daemon=True)
        loader.start()

        # 16 slow large-header connections, each pacing its head over ~8s.
        slow_results = []
        slow_threads = []
        first_sent = threading.Barrier(SLOW_CONNS + 1) if False else None
        started = [0]
        started_lock = threading.Lock()

        def slow_client(index):
            result = {"index": index, "status": None, "error": None, "duration": 0.0}
            t0 = time.monotonic()
            c = None
            try:
                c = Conn("127.0.0.1", PORT, timeout=60)
                head = raw_request_head(BIG_HEADER, path=f"/slow/{index}", keepalive=False)
                chunks = [head[i:i + CHUNK] for i in range(0, len(head), CHUNK)]
                pace = SLOW_SECONDS / max(1, len(chunks) - 1)
                c.sendall(chunks[0])
                with started_lock:
                    started[0] += 1
                for chunk in chunks[1:]:
                    time.sleep(pace)
                    c.sendall(chunk)
                status, headers = c.read_headers()
                c.read_body(headers)
                result["status"] = status
            except Exception as exc:  # noqa: BLE001
                result["error"] = repr(exc)[:200]
            finally:
                result["duration"] = time.monotonic() - t0
                if c is not None:
                    c.close()
                slow_results.append(result)

        for i in range(SLOW_CONNS):
            t = threading.Thread(target=slow_client, args=(i,), daemon=True)
            slow_threads.append(t)
            t.start()

        # Wait until every slow client has sent its first bytes (request born
        # under the OLD generation), then let the worker snapshot it.
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and started[0] < SLOW_CONNS:
            time.sleep(0.1)
        time.sleep(1.5)
        record("all_slow_started_before_cutover", started[0] == SLOW_CONNS,
               f"started={started[0]}/{SLOW_CONNS}")

        # ---- cutover: withdraw the old allowance, publish the new limit ----
        write_conf(NEW_FIELD_SIZE)
        cutover_t = time.monotonic()
        os.kill(master_pid, signal.SIGHUP)
        print(f"cutover SIGHUP sent at t={cutover_t:.3f}", flush=True)
        time.sleep(SETTLE_AFTER_HUP)

        # Boundary 2a: the SAME old keep-alive connection starts a NEW request
        # after the cutover with a header the new limit rejects but the old
        # allowance accepted.  Correct: 431 and immediate new generation.
        p2_status = None
        p2_error = None
        try:
            p_conn.request("GET", "/after-cutover-old-conn",
                           headers={"X-Trace-Data": "A" * BIG_HEADER,
                                    "Connection": "keep-alive"})
            r2 = p_conn.getresponse()
            p2_status = r2.status
            try:
                r2.read()
            except Exception:  # noqa: BLE001 - server may close after 431
                pass
        except Exception as exc:  # noqa: BLE001
            p2_error = repr(exc)[:200]
        record("old_conn_new_request_sees_new_limit", p2_status == 431,
               f"status={p2_status} error={p2_error} (expect 431)")
        try:
            p_conn.close()
        except OSError:
            pass

        # Boundary 2b: a mid-size header (legal under the new limit) on a
        # fresh connection still serves 200.
        mid_status = one_shot(MID_HEADER, keepalive=False, timeout=20)
        record("new_limit_accepts_tracing_header", mid_status == 200,
               f"status={mid_status} (expect 200 for {MID_HEADER}B)")

        # Boundary 2c: an over-new-limit header on a brand-new connection is
        # rejected with 431 (confirms the rewritten config actually reloaded).
        big_new_status = one_shot(BIG_HEADER, keepalive=False, timeout=20)
        record("new_conn_enforces_new_limit", big_new_status == 431,
               f"status={big_new_status} (expect 431)")

        # Wait for the 16 grandfathered slow requests to finish.
        for t in slow_threads:
            t.join(timeout=70)
        slow_ok = [r for r in slow_results if r.get("status") == 200]
        slow_bad = [r for r in slow_results if r.get("status") != 200]
        record("slow_fragmented_requests_pinned_at_start_limit",
               len(slow_ok) == SLOW_CONNS and len(slow_results) == SLOW_CONNS,
               f"ok={len(slow_ok)}/{SLOW_CONNS} bad={json.dumps(slow_bad[:4], ensure_ascii=False)[:600]}")

        small_stop.set()
        loader.join(timeout=5)
        rss_stop.set()
        sampler.join(timeout=2)

        rss_delta_kib = rss_peak - rss_baseline
        record("small_requests_zero_failure", small_stats["fail"] == 0 and small_stats["sent"] >= 50,
               json.dumps(small_stats, ensure_ascii=False)[:400])
        record("extra_rss_within_8mib", rss_delta_kib <= RSS_LIMIT_KIB,
               f"worker_pid={slow_worker_pid} baseline={rss_baseline}KiB peak={rss_peak}KiB "
               f"delta={rss_delta_kib}KiB ({rss_delta_kib/1024:.2f}MiB)")

        # Tree RSS for transparency (master + all live workers).
        tree_rss = 0
        for pid in [master_pid, *child_pids(master_pid)]:
            r = read_rss_kib(pid)
            if r:
                tree_rss += r
        details = {
            "port": PORT,
            "master_pid": master_pid,
            "slow_worker_pid": slow_worker_pid,
            "rss_baseline_kib": rss_baseline,
            "rss_peak_kib": rss_peak,
            "rss_delta_kib": rss_delta_kib,
            "tree_rss_kib_now": tree_rss,
            "small": small_stats,
            "slow": [{"i": r["index"], "status": r["status"], "error": r["error"],
                      "duration": round(r["duration"], 2)} for r in sorted(slow_results, key=lambda x: x["index"])],
            "p2_status": p2_status,
            "mid_status": mid_status,
            "big_new_status": big_new_status,
        }
        failed = [c for c in checks if not c["ok"]]
        verdict = "PASS" if not failed else "FAIL"
        dump_server_log()
        return finish(0 if not failed else 1, checks, details, verdict)
    finally:
        try:
            proc.send_signal(signal.SIGTERM)
        except OSError:
            pass
        try:
            proc.wait(timeout=10)
        except Exception:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
        logf.close()


def finish(code, checks, details, verdict=None):
    if verdict is None:
        verdict = "PASS" if all(c["ok"] for c in checks) and checks else "FAIL"
    print("R13_VERDICT " + json.dumps({"verdict": verdict, "checks": checks, "details": details},
                                      ensure_ascii=False), flush=True)
    print(f"R13_EXIT {code} {verdict}", flush=True)
    return code


if __name__ == "__main__":
    sys.exit(main())
