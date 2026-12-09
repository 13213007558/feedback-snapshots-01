#!/usr/bin/env python3
"""End-to-end acceptance demo for the R29 connection-max-age semantics.

Runs the SAME ASGI app behind real Uvicorn processes for the requested HTTP
backends, drives raw keep-alive connections, and verifies the shared boundary:

* the runtime age setting is applied and withdrawn in the original process
  (via --limit-connection-max-age-control-file, polled by the patched Server);
* a slow streaming response admitted before the shortening delivers its full
  head and tail and is never cut mid-response;
* the first later request on an aged connection is answered completely with
  ``Connection: close`` and the connection then closes;
* fresh short requests keep serving without forced close;
* after withdrawal, one connection carries several short requests and stays up;
* pipelined short requests are both answered;
* short-request P99 overhead versus a pristine healthy control is <= 20 ms.

Usage (inside the Linux lab, or any env with the backend installed):
    python .feedback/connection_age_demo/run_demo.py --backends h11
    /opt/feedback-venv/bin/python .feedback/connection_age_demo/run_demo.py \
        --backends auto --python /opt/feedback-venv/bin/python
"""

from __future__ import annotations

import argparse
import contextlib
import json
import math
import os
import select
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

DEMO_DIR = Path(__file__).resolve().parent
WORKSPACE = DEMO_DIR.parents[1]
POLL_WAIT_AFTER_WRITE = 0.7


def log(message: str) -> None:
    print(f"[r29-demo {time.strftime('%H:%M:%S')}] {message}", flush=True)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def write_control(path: Path, value: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(value, encoding="utf-8")
    os.replace(tmp, path)


def backend_available(python: str, backend: str) -> bool:
    if backend == "h11":
        probe = "import h11"
    else:
        probe = "import httptools"
    result = subprocess.run([python, "-c", probe], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return result.returncode == 0


class Response:
    def __init__(self, status: int, headers: list[tuple[str, str]], body: bytes, elapsed_ms: float):
        self.status = status
        self.headers = [(name.lower(), value) for name, value in headers]
        self.body = body
        self.elapsed_ms = elapsed_ms

    def header(self, name: str) -> str | None:
        wanted = name.lower()
        values = [value for key, value in self.headers if key == wanted]
        return ", ".join(values) if values else None

    def has_connection_close(self) -> bool:
        value = self.header("connection")
        return value is not None and "close" in [token.strip().lower() for token in value.split(",")]


class Conn:
    def __init__(self, host: str, port: int, timeout: float = 10.0):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.stream = self.sock.makefile("rb")
        self.local_port = self.sock.getsockname()[1]

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.stream.close()
        with contextlib.suppress(OSError):
            self.sock.close()

    def send_request(self, target: str, *, method: str = "GET", extra_headers: dict[str, str] | None = None) -> None:
        head = f"{method} {target} HTTP/1.1\r\nHost: r29-demo\r\nConnection: keep-alive\r\n".encode()
        for name, value in (extra_headers or {}).items():
            head += f"{name}: {value}\r\n".encode()
        head += b"\r\n"
        self.sock.sendall(head)

    def request(self, target: str, *, method: str = "GET") -> Response:
        self.send_request(target, method=method)
        return self.read_response()

    def _read_exactly(self, size: int) -> bytes:
        chunks: list[bytes] = []
        remaining = size
        while remaining > 0:
            chunk = self.stream.read(remaining)
            if not chunk:
                raise ConnectionError(f"unexpected EOF while reading {size} bytes")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def read_response(self) -> Response:
        started = time.perf_counter()
        status_line = self.stream.readline()
        if not status_line:
            raise ConnectionError("server closed the connection before a status line")
        parts = status_line.split(b" ", 2)
        status = int(parts[1]) if len(parts) > 1 else 0
        headers: list[tuple[str, str]] = []
        while True:
            line = self.stream.readline()
            if line in (b"\r\n", b"\n", b""):
                break
            name, _, value = line.partition(b":")
            headers.append((name.decode("ascii").strip(), value.decode("ascii").strip()))

        te = (self._header(headers, "transfer-encoding") or "").lower()
        content_length = self._header(headers, "content-length")
        if "chunked" in te:
            body = self._read_chunked()
        elif content_length is not None:
            body = self._read_exactly(int(content_length))
        else:
            body = self.stream.read()
        return Response(status, headers, body, (time.perf_counter() - started) * 1000)

    @staticmethod
    def _header(headers: list[tuple[str, str]], name: str) -> str | None:
        wanted = name.lower()
        for key, value in headers:
            if key.lower() == wanted:
                return value
        return None

    def _read_chunked(self) -> bytes:
        chunks: list[bytes] = []
        while True:
            size_line = self.stream.readline().strip()
            size_text = size_line.split(b";", 1)[0].strip()
            size = int(size_text, 16)
            if size == 0:
                self.stream.readline()  # trailing CRLF after the zero chunk
                break
            chunks.append(self._read_exactly(size))
            self._read_exactly(2)  # chunk trailing CRLF
        return b"".join(chunks)

    def read_eof(self, timeout: float = 5.0) -> bool:
        """Return True if the peer closed the connection (FIN)."""
        self.sock.settimeout(timeout)
        try:
            data = self.stream.read(1)
        except TimeoutError:
            return False
        return data == b""

    def is_closed_by_peer(self, wait: float = 0.8) -> bool:
        readable, _, _ = select.select([self.sock], [], [], wait)
        if not readable:
            return False
        try:
            return self.sock.recv(1) == b""
        except OSError:
            return True


def wait_for_port(host: str, port: int, proc: subprocess.Popen, log_path: Path) -> None:
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            tail = log_path.read_text(encoding="utf-8", errors="replace")[-3000:] if log_path.exists() else ""
            raise RuntimeError(f"server exited early with code {proc.returncode}\n{tail}")
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"server did not listen on {host}:{port}")


def start_server(
    python: str,
    backend: str,
    port: int,
    *,
    control_file: Path | None,
    event_log: Path,
    evidence_dir: Path,
    with_age: bool,
) -> tuple[subprocess.Popen, object]:
    server_log = evidence_dir / f"server-{backend}-{'treatment' if with_age else 'control'}.log"
    log_handle = server_log.open("wb")
    env = os.environ.copy()
    env["PYTHONPATH"] = str(WORKSPACE) + os.pathsep + env.get("PYTHONPATH", "")
    env["R29_EVENT_LOG"] = str(event_log)
    cmd = [
        python,
        "-m",
        "uvicorn",
        "r29_demo_app:app",
        "--app-dir",
        str(DEMO_DIR),
        "--http",
        backend,
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--timeout-keep-alive",
        "30",
        "--log-level",
        "warning",
    ]
    if with_age:
        cmd += ["--limit-connection-max-age", "3600"]
        if control_file is not None:
            cmd += ["--limit-connection-max-age-control-file", str(control_file)]
    proc = subprocess.Popen(cmd, cwd=str(WORKSPACE), stdout=log_handle, stderr=subprocess.STDOUT, env=env)
    try:
        wait_for_port("127.0.0.1", port, proc, server_log)
    except Exception:
        proc.terminate()
        raise
    return proc, log_handle


def stop_server(proc: subprocess.Popen, log_handle: object) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
    with contextlib.suppress(OSError):
        log_handle.close()  # type: ignore[attr-defined]


def percentile(values: list[float], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, math.ceil(fraction * len(ordered)) - 1))
    return ordered[index]


def benchmark_p99(host: str, port: int, samples: int = 120, warmup: int = 20) -> dict:
    conn = Conn(host, port)
    try:
        for _ in range(warmup):
            response = conn.request("/fast")
            assert response.status == 200
        latencies_ms: list[float] = []
        for _ in range(samples):
            started = time.perf_counter()
            conn.send_request("/fast")
            response = conn.read_response()
            latencies_ms.append((time.perf_counter() - started) * 1000)
            assert response.status == 200 and response.body == b"fast-ok"
        return {
            "samples": samples,
            "p50_ms": round(percentile(latencies_ms, 0.50), 3),
            "p99_ms": round(percentile(latencies_ms, 0.99), 3),
            "max_ms": round(max(latencies_ms), 3),
        }
    finally:
        conn.close()


def policy_microbench() -> dict:
    sys.path.insert(0, str(WORKSPACE))
    from uvicorn.protocols.http.max_age import ConnectionMaxAgePolicy

    policy = ConnectionMaxAgePolicy()
    iterations = 2_000_000
    started = time.perf_counter()
    for _ in range(iterations):
        policy.allows_keep_alive(3600)
    elapsed = time.perf_counter() - started
    return {"iterations": iterations, "ns_per_check": round(elapsed / iterations * 1e9, 1)}


def run_backend(backend: str, python: str, host: str, evidence_root: Path) -> dict:
    backend_dir = evidence_root / backend
    backend_dir.mkdir(parents=True, exist_ok=True)
    event_log = backend_dir / "app-events.jsonl"
    control_file = backend_dir / "control.age"
    write_control(control_file, "3600")

    treatment_port = free_port()
    control_port = free_port()
    checks: list[dict] = []
    connection_ids: dict[str, int] = {}
    result: dict = {"backend": backend, "checks": checks}

    def record(name: str, ok: bool, detail: str) -> bool:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        log(f"[{backend}] {'PASS' if ok else 'FAIL'} {name}: {detail}")
        return ok

    treatment = control = None
    treatment_log = control_log = None
    try:
        log(f"[{backend}] starting treatment server on {treatment_port}")
        treatment, treatment_log = start_server(
            python,
            backend,
            treatment_port,
            control_file=control_file,
            event_log=event_log,
            evidence_dir=backend_dir,
            with_age=True,
        )
        log(f"[{backend}] starting pristine control server on {control_port}")
        control, control_log = start_server(
            python,
            backend,
            control_port,
            control_file=None,
            event_log=backend_dir / "control-events.jsonl",
            evidence_dir=backend_dir,
            with_age=False,
        )
        time.sleep(0.4)

        pid_conn = Conn(host, treatment_port)
        pid_resp = pid_conn.request("/pid")
        pid_before = json.loads(pid_resp.body)["pid"]
        pid_conn.close()
        result["server_pid"] = pid_before
        record("same_original_process", isinstance(pid_before, int), f"treatment pid={pid_before}")

        # --- P99 overhead versus the pristine healthy control ---
        p99_control = benchmark_p99(host, control_port)
        p99_treatment = benchmark_p99(host, treatment_port)
        micro = policy_microbench()
        delta_ms = round(p99_treatment["p99_ms"] - p99_control["p99_ms"], 3)
        result["p99_control"] = p99_control
        result["p99_treatment"] = p99_treatment
        result["p99_delta_ms"] = delta_ms
        result["policy_microbench"] = micro
        record(
            "short_request_p99_overhead_within_20ms",
            delta_ms <= 20.0,
            f"control p99={p99_control['p99_ms']}ms treatment p99={p99_treatment['p99_ms']}ms "
            f"delta={delta_ms}ms micro={micro['ns_per_check']}ns/check",
        )

        # --- Core: slow streaming response crosses an online shortening ---
        slow_conn = Conn(host, treatment_port)
        connection_ids["slow_aged_connection_client_port"] = slow_conn.local_port
        tag = f"R29-{backend}-{int(time.time())}"
        target = f"/slow?delay=0.8&tag={tag}"
        slow_conn.send_request(target)
        timer = threading.Timer(0.25, write_control, args=(control_file, "0.25"))
        timer.start()
        slow_resp = slow_conn.read_response()
        timer.join()
        body_text = slow_resp.body.decode("utf-8", errors="replace")
        head_at = body_text.find(f"HEAD:{tag}:")
        tail_at = body_text.find(f":TAIL:{tag}")
        head_ok = head_at >= 0
        tail_ok = tail_at >= 0
        order_ok = head_ok and tail_ok and head_at < tail_at
        no_close_on_slow = not slow_resp.has_connection_close()
        record(
            "slow_response_head_and_tail_delivered_complete",
            slow_resp.status == 200 and head_ok and tail_ok and order_ok,
            f"status={slow_resp.status} head={head_ok} tail={tail_ok} order={order_ok} bytes={len(slow_resp.body)}",
        )
        record(
            "slow_response_not_forced_closed_by_age",
            no_close_on_slow,
            f"connection header={slow_resp.header('connection')!r} elapsed={slow_resp.elapsed_ms:.0f}ms",
        )

        # The next request on the same connection is the last business: complete + close.
        fast_after = slow_conn.request("/fast?seq=after-slow")
        close_on_next = fast_after.has_connection_close()
        body_ok = fast_after.status == 200 and fast_after.body == b"fast-ok"
        eof = slow_conn.read_eof(timeout=5.0)
        record(
            "aged_connection_last_request_complete_with_close",
            body_ok and close_on_next and eof,
            f"status={fast_after.status} body_ok={body_ok} connection_close={close_on_next} peer_eof={eof}",
        )
        slow_conn.close()

        # --- Compliant short request on a fresh (young) connection still served ---
        fresh = Conn(host, treatment_port)
        connection_ids["fresh_short_connection_client_port"] = fresh.local_port
        fresh_resp = fresh.request("/fast")
        fresh_open = fresh.is_closed_by_peer(wait=0.6) is False
        record(
            "fresh_short_request_still_served_without_close",
            fresh_resp.status == 200
            and fresh_resp.body == b"fast-ok"
            and not fresh_resp.has_connection_close()
            and fresh_open,
            f"status={fresh_resp.status} close={fresh_resp.has_connection_close()} still_open={fresh_open}",
        )
        fresh.close()

        # --- Withdraw the setting in the same process ---
        write_control(control_file, "off")
        time.sleep(POLL_WAIT_AFTER_WRITE)
        withdrawn = Conn(host, treatment_port)
        connection_ids["withdrawn_keepalive_connection_client_port"] = withdrawn.local_port
        r1 = withdrawn.request("/fast?seq=w1")
        r2 = withdrawn.request("/fast?seq=w2")
        r1_close = r1.has_connection_close()
        r2_close = r2.has_connection_close()
        stay_open = not withdrawn.is_closed_by_peer(wait=0.8)
        withdraw_ok = (
            r1.status == 200
            and r2.status == 200
            and r1.body == b"fast-ok"
            and r2.body == b"fast-ok"
            and not r1_close
            and not r2_close
            and stay_open
        )
        record(
            "withdraw_restores_keep_alive_on_same_process",
            withdraw_ok,
            f"r1_close={r1_close} r2_close={r2_close} connection_still_open={stay_open}",
        )

        # --- Pipelined short requests on the withdrawn connection ---
        pipeline = Conn(host, treatment_port)
        connection_ids["pipeline_connection_client_port"] = pipeline.local_port
        pipeline.send_request("/fast?seq=p1")
        pipeline.send_request("/fast?seq=p2")
        p1 = pipeline.read_response()
        p2 = pipeline.read_response()
        record(
            "pipelined_requests_both_answered_in_order",
            p1.status == 200
            and p2.status == 200
            and p1.body == b"fast-ok"
            and p2.body == b"fast-ok"
            and not p1.has_connection_close()
            and not p2.has_connection_close(),
            f"statuses={p1.status},{p2.status} close={p1.has_connection_close()},{p2.has_connection_close()}",
        )
        pipeline.close()
        withdrawn.close()

        pid_conn = Conn(host, treatment_port)
        pid_after = json.loads(pid_conn.request("/pid").body)["pid"]
        pid_conn.close()
        record(
            "pid_unchanged_after_apply_and_withdraw", pid_after == pid_before, f"before={pid_before} after={pid_after}"
        )
        result["connection_ids"] = connection_ids
    finally:
        if treatment is not None:
            stop_server(treatment, treatment_log)
        if control is not None:
            stop_server(control, control_log)

    timeline: list[dict] = []
    if event_log.exists():
        for line in event_log.read_text(encoding="utf-8").splitlines():
            try:
                timeline.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    result["app_timeline"] = timeline
    (backend_dir / "evidence.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--backends", default="auto", choices=["auto", "h11", "httptools", "both"])
    parser.add_argument("--evidence-root", default=str(DEMO_DIR / "evidence" / time.strftime("%Y%m%dT%H%M%SZ")))
    args = parser.parse_args()

    if args.backends == "auto":
        backends = [b for b in ("h11", "httptools") if backend_available(args.python, b)]
    elif args.backends == "both":
        backends = ["h11", "httptools"]
    else:
        backends = [args.backends]

    evidence_root = Path(args.evidence_root)
    evidence_root.mkdir(parents=True, exist_ok=True)
    log(f"workspace={WORKSPACE} python={args.python} backends={backends} evidence={evidence_root}")

    all_ok = True
    summaries = []
    for backend in backends:
        if not backend_available(args.python, backend):
            log(f"[{backend}] SKIPPED: {args.python} cannot import the backend")
            summaries.append({"backend": backend, "skipped": True})
            continue
        try:
            result = run_backend(backend, args.python, args.host, evidence_root)
        except Exception as exc:  # noqa: BLE001 - the demo reports and continues
            log(f"[{backend}] ERROR: {type(exc).__name__}: {exc}")
            (evidence_root / backend).mkdir(parents=True, exist_ok=True)
            (evidence_root / backend / "fatal.json").write_text(
                json.dumps({"error": f"{type(exc).__name__}: {exc}"}, indent=2), encoding="utf-8"
            )
            all_ok = False
            summaries.append({"backend": backend, "failed": True, "error": str(exc)})
            continue
        backend_ok = all(check["ok"] for check in result["checks"])
        all_ok = all_ok and backend_ok
        summaries.append(
            {
                "backend": backend,
                "ok": backend_ok,
                "checks": result["checks"],
                "p99_delta_ms": result.get("p99_delta_ms"),
                "server_pid": result.get("server_pid"),
            }
        )

    summary_path = evidence_root / "summary.json"
    summary_path.write_text(
        json.dumps({"ok": all_ok, "backends": summaries}, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(
        "R29_DEMO_SUMMARY "
        + json.dumps(
            {
                "ok": all_ok,
                "backends": [
                    {
                        "backend": s["backend"],
                        "ok": s.get("ok"),
                        "skipped": s.get("skipped", False),
                        "failed": s.get("failed", False),
                        "p99_delta_ms": s.get("p99_delta_ms"),
                    }
                    for s in summaries
                ],
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    log(f"evidence written to {evidence_root}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
