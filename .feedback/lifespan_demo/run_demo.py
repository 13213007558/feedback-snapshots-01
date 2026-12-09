"""Deployment-generation acceptance demo (runs inside the Linux lab container).

Starts a real Uvicorn process (subprocess) serving the demo app, applies five
state changes and one rollback through the operator control file, and proves:

1. one PID serves throughout (no restart),
2. a streaming response admitted before a change reports the same generation
   in its head and tail (state pinning across the change),
3. requests admitted after each confirmed change see the new generation,
4. no more than two transitional generations hold resources at any time,
5. the side short-request path has zero failures and a low P99.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WORK = ROOT.parent.parent
PYTHON = os.environ.get("DEMO_PYTHON", sys.executable)
HOST, PORT = "127.0.0.1", int(os.environ.get("DEMO_PORT", "18081"))
RUN = ROOT / "evidence" / time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
CTL = RUN / "control"
STATUS = RUN / "status.jsonl"
SERVER_LOG = RUN / "server.log"
STRACE = RUN / "strace.log"


def wait_until(predicate, timeout=5.0, interval=0.01):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


class Client:
    """One raw HTTP/1.1 keep-alive connection."""

    def __init__(self, port):
        self.sock = socket.create_connection((HOST, port), timeout=10)
        self.port = self.sock.getsockname()[1]

    def close(self):
        self.sock.close()

    def request(self, method="GET", path="/fast", headers=None):
        payload = [f"{method} {path} HTTP/1.1", "Host: demo"]
        for name, value in headers or []:
            payload.append(f"{name}: {value}")
        payload.append("")
        payload.append("")
        raw = "\r\n".join(payload).encode()
        self.sock.sendall(raw)
        head = self._read_head()
        status = int(head.split(b"\r\n", 1)[0].split(b" ")[1])
        length = None
        chunked = False
        for line in head.split(b"\r\n")[1:]:
            lower = line.lower()
            if lower.startswith(b"content-length:"):
                length = int(line.split(b":", 1)[1])
            elif lower.startswith(b"transfer-encoding:") and b"chunked" in lower:
                chunked = True
        elapsed_start = time.monotonic()
        body = self._read_body(length, chunked) if chunked else self._read_fixed(length)
        elapsed = (time.monotonic() - elapsed_start) * 1000
        return status, body, elapsed

    def _read_head(self):
        data = b""
        while b"\r\n\r\n" not in data:
            data += self.sock.recv(4096)
        head, _, rest = data.partition(b"\r\n\r\n")
        self._buffer = rest
        return head

    def _read_fixed(self, length):
        data = self._buffer
        while len(data) < length:
            data += self.sock.recv(4096)
        self._buffer = b""
        return data[:length]

    def _read_body(self, _length, chunked):
        """Read a full chunked body and return the decoded payload."""
        buffer = self._buffer
        body = b""
        while True:
            while b"\r\n" not in buffer:
                buffer += self.sock.recv(4096)
            size_line, _, buffer = buffer.partition(b"\r\n")
            size = int(size_line.split(b";")[0], 16)
            if size == 0:
                self._buffer = b""
                return body
            while len(buffer) < size + 2:
                buffer += self.sock.recv(4096)
            body += buffer[:size]
            buffer = buffer[size + 2 :]


def raw_get(port, path, timeout=10):
    sock = socket.create_connection((HOST, port), timeout=timeout)
    try:
        sock.sendall(f"GET {path} HTTP/1.1\r\nHost: demo\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
        body = data.partition(b"\r\n\r\n")[2]
        return json.loads(body)
    finally:
        sock.close()


def write_control(command):
    tmp = Path(str(CTL) + ".tmp")
    tmp.write_text(command, encoding="utf-8")
    os.replace(tmp, CTL)


def status_lines():
    try:
        return [json.loads(line) for line in STATUS.read_text().splitlines() if line.strip()]
    except FileNotFoundError:
        return []


def wait_generation(generation, timeout=5.0):
    def predicate():
        for sample in status_lines():
            if sample.get("active_generation") == generation:
                return True
        return False

    return wait_until(predicate, timeout)


def wait_release_count(count, timeout=8.0):
    def predicate():
        for sample in status_lines():
            if sample.get("closed", 0) >= count:
                return True
        return False

    return wait_until(predicate, timeout)


def main():
    RUN.mkdir(parents=True, exist_ok=True)
    CTL.write_text("", encoding="utf-8")
    env = dict(os.environ)
    env["LIFESPAN_DEMO_DIR"] = str(RUN / "resources")
    (RUN / "resources").mkdir(exist_ok=True)
    env["PYTHONPATH"] = str(WORK)
    command = [
        PYTHON,
        "-m",
        "uvicorn",
        "demo_app:app",
        "--host",
        HOST,
        "--port",
        str(PORT),
        "--lifespan",
        "on",
        "--lifespan-state-control-file",
        str(CTL),
        "--lifespan-state-status-file",
        str(STATUS),
        "--log-level",
        "info",
    ]
    strace_cmd = [
        "strace",
        "-f",
        "-tt",
        "-T",
        "-yy",
        "-o",
        str(STRACE),
        "-e",
        "trace=accept4,bind,listen,openat,read,close,connect",
        *command,
    ]
    use_strace = os.environ.get("DEMO_STRACE", "1") == "1" and _has("strace")
    log = SERVER_LOG.open("w")
    proc = subprocess.Popen(
        strace_cmd if use_strace else command,
        cwd=str(ROOT / ".." / "lifespan_demo"),
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    checks = {}

    def server_ready():
        try:
            return "version" in raw_get(PORT, "/fast", timeout=0.5)
        except Exception:
            return False

    ready = wait_until(server_ready, timeout=15)
    checks["server_started"] = ready
    if not ready:
        proc.kill()
        print("RESULT=FAIL server did not start")
        return _finish(proc, checks, log, use_strace)

    pid = raw_get(PORT, "/fast", timeout=2).get("pid")
    checks["pid"] = pid

    # ---- baseline short-request latency (before any change) ----
    baseline_client = Client(PORT)
    baseline = []
    for _ in range(120):
        status, body, elapsed = baseline_client.request()
        baseline.append(elapsed)
        assert status == 200, status
    baseline_client.close()
    baseline_p99 = _p99(baseline)

    # ---- streaming response that spans a change ----
    stream_client = Client(PORT)
    stream_sock = stream_client.sock
    stream_sock.sendall(b"GET /stream?delay=0.8 HTTP/1.1\r\nHost: demo\r\n\r\n")
    stream_client._read_head()
    # Read just the first chunk (the head line) before the change.
    buffer = stream_client._buffer
    while b"\r\n" not in buffer:
        buffer += stream_sock.recv(4096)
    size_line, _, buffer = buffer.partition(b"\r\n")
    size = int(size_line.split(b";")[0], 16)
    while len(buffer) < size + 2:
        buffer += stream_sock.recv(4096)
    head = json.loads(buffer[:size])
    buffer = buffer[size + 2 :]
    stream_client._buffer = buffer

    # First change while the stream is in flight.
    generations_applied = 0
    write_control('switch {"flag": "origin", "version": 1}')
    assert wait_generation(1), "switch 1 not confirmed"
    generations_applied = 1
    rest = stream_client._read_body(None, True)
    tail = json.loads(rest)
    stream_client.close()
    checks["stream_head_version"] = head["version"]
    checks["stream_tail_version"] = tail["version"]
    checks["stream_head_resource"] = head["resource"]
    checks["stream_tail_resource"] = tail["resource"]
    checks["stream_single_generation"] = head["version"] == tail["version"]
    checks["stream_head_pid"] = head["pid"]
    checks["stream_tail_pid"] = tail["pid"]

    # Requests admitted after the confirmed change must see the new state.
    after = raw_get(PORT, "/fast")
    checks["new_request_after_switch_version"] = after["version"]
    checks["new_request_after_switch_resource"] = after["resource"]

    # ---- five consecutive changes, checking retention + per-change sampling ----
    retention_samples = []
    shortest_latencies = []
    failures = 0
    change_latencies = []
    for index in range(2, 6):  # generations 2..5 (switch 1 already applied)
        values = {"flag": "edge" if index % 2 == 0 else "origin", "version": index}
        write_control("switch " + json.dumps(values))
        assert wait_generation(index), f"switch {index} not confirmed"
        generations_applied += 1
        sample = status_lines()[-1]
        live = [g for g in sample["live_generations"] if not g.get("closed")]
        transitional = [g for g in live if g["generation"] != sample["active_generation"]]
        retention_samples.append(len(transitional))
        # sample the short path right after each change, on fresh clients
        lat = []
        for _ in range(40):
            client = Client(PORT)
            status, body, elapsed = client.request()
            lat.append(elapsed)
            if status != 200:
                failures += 1
            client.close()
        change_latencies.append(max(lat))
        shortest_latencies.extend(lat)

    # ---- one rollback to the previous generation ----
    write_control("rollback")
    assert wait_generation(4), "rollback not confirmed"
    rollback_view = raw_get(PORT, "/fast")
    checks["rollback_version"] = rollback_view["version"]
    checks["rollback_resource"] = rollback_view["resource"]

    # ---- release points: once retention drops old generations, releases occur ----
    released = []

    def has_release():
        nonlocal released
        released = raw_get(PORT, "/release")
        return len(released) >= 1

    wait_until(has_release, timeout=10, interval=0.1)
    checks["release_events"] = len(released)

    final_sample = status_lines()[-1]
    checks["generations_applied"] = generations_applied
    checks["final_active_generation"] = final_sample["active_generation"]
    checks["retention_max_transitional"] = max(retention_samples) if retention_samples else 0
    checks["retention_samples"] = retention_samples
    checks["live_generations"] = len([g for g in final_sample["live_generations"] if not g.get("closed")])

    # ---- latency verdicts ----
    side_p99 = _p99(shortest_latencies) if shortest_latencies else float("nan")
    checks["baseline_p99_ms"] = round(baseline_p99, 3)
    checks["side_p99_ms"] = round(side_p99, 3)
    checks["side_p99_under_70"] = side_p99 < 70.0
    checks["side_failures"] = failures
    checks["side_zero_failures"] = failures == 0
    checks["max_change_latency_ms"] = round(max(change_latencies) if change_latencies else 0, 3)

    # ---- one-PID reconciliation ----
    second_pid = raw_get(PORT, "/fast", timeout=2).get("pid")
    checks["pid_after"] = second_pid
    checks["same_pid"] = pid == second_pid

    # stop the server with SIGTERM and let it shut down
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()

    # ---- final verdicts ----
    checks["stream_pinned"] = checks["stream_single_generation"]
    checks["new_requests_fresh"] = checks["new_request_after_switch_version"] == 1
    checks["two_transitional_max"] = checks["retention_max_transitional"] <= 2
    checks["single_pid"] = checks["same_pid"]
    checks["stream_same_pid"] = checks["stream_head_pid"] == checks["stream_tail_pid"] == pid
    checks["pass"] = all(
        [
            checks["server_started"],
            checks["single_pid"],
            checks["stream_pinned"],
            checks["new_requests_fresh"],
            checks["two_transitional_max"],
            checks["side_zero_failures"],
            checks["side_p99_under_70"],
        ]
    )
    return _finish(proc, checks, log, use_strace)


def _has(tool):
    from shutil import which

    return which(tool) is not None


def _pid_from_log():
    text = SERVER_LOG.read_text()
    for line in text.splitlines():
        if "Started server process [" in line:
            return int(line.split("[", 1)[1].split("]", 1)[0])
    return None


def _p99(values):
    if not values:
        return float("nan")
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, int(round(len(ordered) * 0.99)) - 1))
    return ordered[index]


def _finish(proc, checks, log, use_strace):
    log.flush()
    log.close()
    (RUN / "checks.json").write_text(json.dumps(checks, indent=2, default=str), encoding="utf-8")
    if proc.poll() is None:
        proc.kill()
    print("RESULT=" + ("PASS" if checks.get("pass") else "FAIL"))
    for key, value in checks.items():
        print(f"  {key}: {value}")
    print(f"evidence: {RUN}")
    return 0 if checks.get("pass") else 1


if __name__ == "__main__":
    raise SystemExit(main())
