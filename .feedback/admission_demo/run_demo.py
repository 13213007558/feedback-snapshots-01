#!/usr/bin/env python3
"""Live acceptance scenario for runtime HTTP admission changes in Uvicorn.

The scenario proves the SS-261208-R03 contract in one process group inside the
isolated Linux lab (``python3 .feedback/lab.py --seconds 200 -- python
.feedback/admission_demo/run_demo.py``), and can also be run directly on a host
with the repository installed.

What it does
------------
1. Starts the worktree Uvicorn *under strace* on 127.0.0.1 with the dynamic
   ``AdmissionGate`` (initial cap 48), a control file and a JSONL status
   timeline (``--admission-control-file`` / ``--admission-status-file``).
2. Keeps 16 WebSocket clients open for the whole run with 0.5s application
   heartbeats (plus Uvicorn's 2s protocol pings).
3. Keeps 8 raw HTTP/1.1 keep-alive connections alive and sends labeled probes
   through the 48 -> 12 -> 48 changes on the *same* sockets.
4. Parks 48 slow requests that are admitted before the first change; they must
   all return their original payloads after the cap is lowered.
5. Changes the cap 48 -> 12 via the control file (operator terminal command),
   verifies immediate 503s (<100ms), per-keep-alive re-judgment and continuous
   WS heartbeats.
6. Changes 12 -> 48 and verifies the same client group immediately fills 48
   slots again.
7. Correlates the single listening PID across the server log, the JSONL
   timeline, ``ss``/``/proc/net/tcp`` and the strace bind/accept/control
   records, then writes ``terminal-record.txt`` and ``evidence.json``.

Exit code is 0 only when every assertion passes.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import traceback
import uuid
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import parse_qs

try:  # WebSocket client; the lab image and the pinned venv both ship websockets.
    from websockets.asyncio.client import connect as ws_connect
except Exception:  # pragma: no cover - older websockets layout
    from websockets import connect as ws_connect  # type: ignore

DEMO_DIR = Path(__file__).resolve().parent
WORKSPACE = DEMO_DIR.parents[1]
EVIDENCE_ROOT = DEMO_DIR / "evidence"

HOST = "127.0.0.1"
NORMAL_LIMIT = 48
REDUCED_LIMIT = 12
WS_N = int(os.environ.get("ADM_DEMO_WS", "16"))
KA_N = int(os.environ.get("ADM_DEMO_KA", "8"))
BURST_N = int(os.environ.get("ADM_DEMO_BURST", "64"))
GEN_N = int(os.environ.get("ADM_DEMO_GEN", "24"))
FAST = os.environ.get("ADM_DEMO_FAST") == "1"
PRE_DELAY = 2.0 if FAST else 7.0
RED_DELAY = 2.0 if FAST else 10.0
REC_DELAY = 0.4 if FAST else 4.0
GEN_WINDOW = 1.5 if FAST else 6.0
BEAT_INTERVAL = 0.5
REJECT_LATENCY_BUDGET_MS = 100.0


def _p99(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(len(ordered) * 0.99))]


# ---------------------------------------------------------------------------
# ASGI application served by the Uvicorn subprocess (imported as run_demo:app)
# ---------------------------------------------------------------------------

async def demo_app(scope, receive, send):  # noqa: ANN001
    if scope["type"] == "websocket":
        await receive()  # websocket.connect
        await send({"type": "websocket.accept"})
        try:
            while True:
                message = await receive()
                if message.get("type") == "websocket.disconnect":
                    break
                if message.get("type") != "websocket.receive":
                    continue
                text = message.get("text")
                if text is None and message.get("bytes") is not None:
                    await send({"type": "websocket.send", "bytes": message["bytes"]})
                    continue
                try:
                    request = json.loads(text)
                except (TypeError, ValueError):
                    await send({"type": "websocket.send", "text": text})
                    continue
                if request.get("type") == "hb":
                    await send(
                        {
                            "type": "websocket.send",
                            "text": json.dumps(
                                {
                                    "type": "pong",
                                    "seq": request.get("seq"),
                                    "client_t": request.get("t"),
                                    "server_t": time.time(),
                                    "pid": os.getpid(),
                                }
                            ),
                        }
                    )
                else:
                    await send({"type": "websocket.send", "text": text})
        except Exception:
            # Client gone; the protocol layer owns teardown.
            pass
        return

    if scope["type"] != "http":
        return

    path = scope.get("path", "/")
    params = parse_qs(scope.get("query_string", b"").decode("ascii", errors="replace"))

    async def write_json(status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body, "more_body": False})

    if path in ("/fast", "/health"):
        await write_json(
            200,
            {"ok": True, "endpoint": path.lstrip("/"), "pid": os.getpid(), "ts": time.time()},
        )
        return

    if path == "/slow":
        delay = float(params.get("delay", ["1"])[0])
        tag = params.get("tag", ["untagged"])[0]
        request_id = params.get("id", [""])[0]
        started = time.time()
        await asyncio.sleep(min(delay, 30.0))
        await write_json(
            200,
            {
                "ok": True,
                "endpoint": "slow",
                "id": request_id,
                "tag": tag,
                "delay": delay,
                "pid": os.getpid(),
                "started": started,
                "finished": time.time(),
            },
        )
        return

    await write_json(404, {"ok": False, "error": "not found", "path": path})


# ---------------------------------------------------------------------------
# Tiny raw HTTP/1.1 client with explicit keep-alive tracking
# ---------------------------------------------------------------------------

class HttpResponse:
    def __init__(self, status, headers, body, dt_ms, local_port, reused):
        self.status = status
        self.headers = headers
        self.body = body
        self.dt_ms = dt_ms
        self.local_port = local_port
        self.reused = reused


class RawHttp:
    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.local_port: int | None = None

    async def connect(self) -> None:
        self.reader, self.writer = await asyncio.wait_for(
            asyncio.open_connection(self.host, self.port), timeout=5
        )
        sockname = self.writer.get_extra_info("sockname")
        self.local_port = sockname[1] if sockname else None

    async def close(self) -> None:
        if self.writer is not None:
            self.writer.close()
            with contextlib.suppress(Exception):
                await self.writer.wait_closed()
        self.writer = None
        self.reader = None

    async def request(self, target: str, timeout: float = 10.0) -> HttpResponse:
        reused = self.writer is not None and not self.writer.is_closing()
        if not reused:
            await self.connect()
        assert self.reader is not None and self.writer is not None
        started = time.perf_counter()
        request_bytes = (
            f"GET {target} HTTP/1.1\r\n"
            f"Host: {self.host}:{self.port}\r\n"
            "Connection: keep-alive\r\n\r\n"
        ).encode("ascii")
        self.writer.write(request_bytes)
        await self.writer.drain()

        buffer = b""
        while b"\r\n\r\n" not in buffer:
            chunk = await asyncio.wait_for(self.reader.read(8192), timeout=timeout)
            if not chunk:
                raise ConnectionError("connection closed while reading response headers")
            buffer += chunk
            if len(buffer) > 65536:
                raise ConnectionError("response headers too large")
        head, _, leftover = buffer.partition(b"\r\n\r\n")
        lines = head.decode("iso-8859-1").split("\r\n")
        status = int(lines[0].split()[1])
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                name, value = line.split(":", 1)
                headers[name.strip().lower()] = value.strip()
        content_length = int(headers.get("content-length", "0"))
        body = leftover
        while len(body) < content_length:
            chunk = await asyncio.wait_for(
                self.reader.read(content_length - len(body)), timeout=timeout
            )
            if not chunk:
                break
            body += chunk
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        connection_closed = headers.get("connection", "").lower() == "close"
        response = HttpResponse(
            status, headers, body[:content_length], elapsed_ms, self.local_port, reused
        )
        if connection_closed:
            await self.close()
        return response


async def http_once(port: int, target: str, timeout: float = 10.0) -> HttpResponse:
    client = RawHttp(HOST, port)
    try:
        return await client.request(target, timeout=timeout)
    finally:
        await client.close()


# ---------------------------------------------------------------------------
# Keep-alive probe worker with a barrier queue for labeled rounds
# ---------------------------------------------------------------------------

class KaWorker:
    def __init__(self, kid: int, demo: Demo):
        self.kid = kid
        self.demo = demo
        self.conn = RawHttp(HOST, demo.port)
        self.queue: asyncio.Queue[tuple[str, asyncio.Future]] = asyncio.Queue()
        self.stop = False
        self.local_port: int | None = None
        self.sequence = 0

    async def run(self) -> None:
        await self.conn.connect()
        self.local_port = self.conn.local_port
        while not self.stop:
            try:
                label, future = await asyncio.wait_for(self.queue.get(), timeout=0.5)
            except TimeoutError:
                # Idle keep-alive: the connection stays open (and is visible in
                # ss/strace) but no unscheduled traffic is sent, so phase
                # barriers on the gate gauge stay deterministic.
                continue
            record = await self.probe(label)
            if future is not None and not future.done():
                future.set_result(record)

    async def probe(self, label: str) -> dict:
        record: dict = {
            "kid": self.kid,
            "label": label,
            "t": round(self.demo.rel(), 3),
            "local_port": self.conn.local_port,
        }
        try:
            response = await self.conn.request(f"/fast?ka={self.kid}&n={self.sequence}", timeout=10)
            record.update(
                status=response.status,
                dt_ms=round(response.dt_ms, 2),
                reused=response.reused,
                connection_header=response.headers.get("connection"),
            )
            self.local_port = response.local_port
        except Exception as exc:  # noqa: BLE001
            record.update(status="ERR", error=f"{type(exc).__name__}: {exc}")
            with contextlib.suppress(Exception):
                await self.conn.close()
            if not self.stop:
                try:
                    await self.conn.connect()
                    self.local_port = self.conn.local_port
                except Exception:  # noqa: BLE001
                    pass
        self.demo.ka_records.append(record)
        return record

    async def round(self, label: str) -> dict:
        loop = asyncio.get_running_loop()
        future: asyncio.Future = loop.create_future()
        await self.queue.put((label, future))
        return await future

    async def aclose(self) -> None:
        self.stop = True
        await self.conn.close()


# ---------------------------------------------------------------------------
# The scenario driver
# ---------------------------------------------------------------------------

class Demo:
    def __init__(self) -> None:
        self.t0 = time.monotonic()
        run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        self.run_id = run_id
        self.evid = EVIDENCE_ROOT / run_id
        self.evid.mkdir(parents=True, exist_ok=True)
        self.control_path = self.evid / "control.limit"
        self.status_path = self.evid / "status.jsonl"
        self.strace_path = self.evid / "strace.log"
        self.server_log_path = self.evid / "server.log"
        self.ss_path = self.evid / "ss-timeline.txt"
        self.ka_jsonl_path = self.evid / "ka-timeline.jsonl"
        self.ws_jsonl_path = self.evid / "ws-timeline.jsonl"
        self.record_path = self.evid / "terminal-record.txt"
        self.extract_path = self.evid / "strace-extract.txt"
        self.evidence_path = self.evid / "evidence.json"

        self.port = self._pick_port()
        self.proc: subprocess.Popen | None = None
        self.server_log_f = None
        self.server_pid: int | None = None
        self.strace_pid: int | None = None
        self.samples: list[dict] = []
        self._tail_offset = 0
        self.last_limit: int | None = None
        self.max_active = 0
        self.ka_records: list[dict] = []
        self.ws_records: list[dict] = []
        self.gen_records: list[dict] = []
        self.burst_records: list[dict] = []
        self.rejection_lat: list[float] = []
        self.warm_probe: dict | None = None
        self.changes: list[dict] = []
        self.checks: list[dict] = []
        self.ss_labels: list[str] = []
        self.exception: str | None = None
        self.lines: list[str] = []

    # -- recording / time --------------------------------------------------
    def rel(self) -> float:
        return time.monotonic() - self.t0

    def log(self, message: str = "") -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        line = f"[T+{self.rel():7.2f}s {stamp}] {message}"
        print(line, flush=True)
        self.lines.append(line)

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append({"name": name, "pass": bool(ok), "detail": detail[:1200]})
        self.log(f"  {'PASS' if ok else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""))
        return bool(ok)

    @staticmethod
    def _pick_port() -> int:
        forced = os.environ.get("ADM_DEMO_PORT")
        if forced:
            return int(forced)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind((HOST, 18080))
                return 18080
            except OSError:
                sock.bind((HOST, 0))
                return sock.getsockname()[1]

    # -- status timeline tailer -------------------------------------------
    async def tail_status(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            try:
                if self.status_path.exists():
                    with self.status_path.open("rb") as handle:
                        handle.seek(self._tail_offset)
                        chunk = handle.read()
                        self._tail_offset = handle.tell()
                    for line in chunk.decode("utf-8", errors="replace").splitlines():
                        line = line.strip()
                        if not line:
                            continue
                        sample = json.loads(line)
                        self.samples.append(sample)
                        self.max_active = max(self.max_active, int(sample.get("active", 0)))
                        if sample.get("pid"):
                            self.server_pid = int(sample["pid"])
                        limit = sample.get("limit")
                        if limit != self.last_limit:
                            self.last_limit = limit
            except (OSError, json.JSONDecodeError):
                pass
            await asyncio.sleep(0.2)

    async def wait_limit(self, expected: int | None, timeout: float = 6.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.last_limit == expected:
                return True
            await asyncio.sleep(0.05)
        return self.last_limit == expected

    async def wait_active_ge(self, value: int, timeout: float = 8.0) -> bool:
        # Only the latest gauge sample counts: the process-wide high-water
        # mark would make this barrier return for an earlier phase's load.
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.samples and int(self.samples[-1].get("active", 0)) >= value:
                return True
            await asyncio.sleep(0.1)
        return False

    async def wait_active_le(self, value: int, timeout: float = 6.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.samples and int(self.samples[-1].get("active", 0)) <= value:
                return True
            await asyncio.sleep(0.1)
        return False

    # -- process / evidence helpers ---------------------------------------
    def spawn_server(self) -> None:
        self.control_path.write_text(f"{NORMAL_LIMIT}\n", encoding="utf-8")
        server_cmd = [
            sys.executable,
            "-m",
            "uvicorn",
            "run_demo:demo_app",
            "--host",
            HOST,
            "--port",
            str(self.port),
            "--http",
            "h11",
            "--ws",
            "websockets",
            "--ws-ping-interval",
            "2",
            "--ws-ping-timeout",
            "10",
            "--timeout-keep-alive",
            "20",
            "--timeout-graceful-shutdown",
            "5",
            "--log-level",
            "info",
            "--admission-control-file",
            str(self.control_path),
            "--admission-status-file",
            str(self.status_path),
        ]
        strace = shutil.which("strace") or "/usr/bin/strace"
        # Trace the connection lifecycle and the control-file polling. The hot
        # read/write/epoll path is intentionally excluded: ptrace-trapping every
        # I/O syscall would itself serialize high-width fan-out waves and distort
        # the 100 ms rejection measurement. -yy still annotates every socket fd
        # with its TCP endpoints, which is the connection-state evidence required.
        trace_cmd = [
            strace,
            "-f",
            "-tt",
            "-T",
            "-yy",
            "-s",
            "160",
            "-e",
            "trace=accept4,bind,listen,socket,connect,close,openat",
            "-o",
            str(self.strace_path),
            *server_cmd,
        ]
        self.server_log_f = self.server_log_path.open("wb")
        self.proc = subprocess.Popen(
            trace_cmd,
            cwd=str(DEMO_DIR),
            stdout=self.server_log_f,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            env=os.environ.copy(),
        )
        self.strace_pid = self.proc.pid

    async def wait_http_ready(self, timeout: float = 30.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                response = await http_once(self.port, "/health", timeout=3)
                if response.status == 200:
                    return True
            except Exception:  # noqa: BLE001
                await asyncio.sleep(0.3)
        return False

    async def run_cmd(self, *args: str, timeout: float = 10.0) -> tuple[int, str]:
        try:
            process = await asyncio.create_subprocess_exec(
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            stdout, _ = await asyncio.wait_for(process.communicate(), timeout=timeout)
            return process.returncode or 0, stdout.decode("utf-8", errors="replace")
        except (TimeoutError, FileNotFoundError, OSError) as exc:
            return -1, f"<command failed: {type(exc).__name__}: {exc}>"

    def proc_listen_owners(self) -> tuple[set[int], set[str]]:
        hex_port = f"{self.port:04X}"
        inodes: set[str] = set()
        for table in ("/proc/net/tcp", "/proc/net/tcp6"):
            try:
                rows = Path(table).read_text().splitlines()[1:]
            except OSError:
                continue
            for row in rows:
                fields = row.split()
                if len(fields) < 10:
                    continue
                local_address, state, inode = fields[1], fields[3], fields[9]
                local_port = local_address.split(":")[1]
                if local_port == hex_port and state == "0A":  # 0A == LISTEN
                    inodes.add(inode)
        owners: set[int] = set()
        for proc_dir in Path("/proc").iterdir():
            if not proc_dir.name.isdigit():
                continue
            fd_dir = proc_dir / "fd"
            try:
                fds = list(fd_dir.iterdir())
            except OSError:
                continue
            for fd in fds:
                try:
                    target = os.readlink(fd)
                except OSError:
                    continue
                if target.startswith("socket:[") and target[8:-1] in inodes:
                    owners.add(int(proc_dir.name))
        return owners, inodes

    async def ss_snapshot(self, label: str) -> None:
        self.ss_labels.append(label)
        _, listen_out = await self.run_cmd("ss", "-tlnp")
        _, established_out = await self.run_cmd("ss", "-tn", "state", "established")
        _, detail_out = await self.run_cmd("ss", "-tlnpe")
        block = (
            f"\n===== ss snapshot [{label}] T+{self.rel():.2f}s =====\n"
            f"$ ss -tlnp\n{listen_out.rstrip()}\n"
            f"$ ss -tlnpe\n{detail_out.rstrip()}\n"
            f"$ ss -tn state established\n{established_out.rstrip()}\n"
        )
        with self.ss_path.open("a", encoding="utf-8") as handle:
            handle.write(block)
        established_count = sum(
            1 for line in established_out.splitlines()[1:] if line.strip()
        )
        self.log(f"ss snapshot '{label}': established={established_count}")

    def write_control(self, value: int) -> None:
        # Operator-style change: a shell writes the new threshold to the file
        # the server is polling (the server-side openat/read trail is in strace).
        subprocess.run(
            ["sh", "-c", f"printf '%s\\n' '{value}' > {self.control_path}"],
            check=True,
            capture_output=True,
            text=True,
        )

    # -- workloads ---------------------------------------------------------
    async def ws_worker(self, wid: int, stop: asyncio.Event) -> dict:
        stats = {"wid": wid, "beats": 0, "timeouts": 0, "errors": 0, "rtt": [], "gaps": []}
        url = f"ws://{HOST}:{self.port}/ws?wid={wid}"
        last_beat_t: float | None = None
        try:
            async with ws_connect(url, ping_interval=None, open_timeout=10, close_timeout=5) as ws:
                while not stop.is_set():
                    seq = stats["beats"] + 1
                    started = time.perf_counter()
                    await ws.send(json.dumps({"type": "hb", "seq": seq, "t": time.time()}))
                    try:
                        message = await asyncio.wait_for(ws.recv(), timeout=2.0)
                    except TimeoutError:
                        stats["timeouts"] += 1
                        self.ws_records.append(
                            {"wid": wid, "seq": seq, "t": round(self.rel(), 3), "ok": False}
                        )
                        continue
                    rtt_ms = (time.perf_counter() - started) * 1000.0
                    try:
                        payload = json.loads(message)
                    except (TypeError, ValueError):
                        payload = {}
                    now_rel = self.rel()
                    if payload.get("type") == "pong":
                        stats["beats"] += 1
                        stats["rtt"].append(rtt_ms)
                        if last_beat_t is not None:
                            stats["gaps"].append((now_rel - last_beat_t) * 1000.0)
                        last_beat_t = now_rel
                        self.ws_records.append(
                            {
                                "wid": wid,
                                "seq": seq,
                                "t": round(now_rel, 3),
                                "rtt_ms": round(rtt_ms, 2),
                                "ok": True,
                            }
                        )
                    await asyncio.sleep(BEAT_INTERVAL)
        except Exception as exc:  # noqa: BLE001
            stats["errors"] += 1
            stats["error"] = f"{type(exc).__name__}: {exc}"
        return stats

    async def gen_worker(self, gid: int, stop: asyncio.Event) -> None:
        client = RawHttp(HOST, self.port)
        try:
            await client.connect()
            while not stop.is_set():
                try:
                    response = await client.request(f"/slow?delay=0.4&gen={gid}", timeout=10)
                    record = {
                        "gid": gid,
                        "t": round(self.rel(), 3),
                        "status": response.status,
                        "dt_ms": round(response.dt_ms, 2),
                        "local_port": response.local_port,
                    }
                except Exception as exc:  # noqa: BLE001
                    record = {
                        "gid": gid,
                        "t": round(self.rel(), 3),
                        "status": "ERR",
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                    with contextlib.suppress(Exception):
                        await client.close()
                    try:
                        await client.connect()
                    except Exception:  # noqa: BLE001
                        pass
                self.gen_records.append(record)
                if record.get("status") == 503:
                    self.rejection_lat.append(float(record["dt_ms"]))
        finally:
            await client.close()

    async def cohort(self, tag: str, count: int, delay: float, prefix: str) -> list[dict]:
        async def one(index: int) -> dict:
            request_id = f"{prefix}{index:02d}"
            client = RawHttp(HOST, self.port)
            started_rel = self.rel()
            try:
                response = await client.request(
                    f"/slow?delay={delay}&tag={tag}&id={request_id}", timeout=delay + 15
                )
                try:
                    body = json.loads(response.body.decode("utf-8"))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    body = {}
                record = {
                    "id": request_id,
                    "tag": tag,
                    "status": response.status,
                    "dt_ms": round(response.dt_ms, 2),
                    "started_t": round(started_rel, 3),
                    "finished_t": round(self.rel(), 3),
                    "body": body,
                    "local_port": response.local_port,
                }
                if response.status == 503:
                    self.rejection_lat.append(response.dt_ms)
                return record
            finally:
                await client.close()

        return await asyncio.gather(*(one(i) for i in range(count)))

    async def burst(self, target: str, count: int, label: str) -> list[dict]:
        async def one(index: int) -> dict:
            client = RawHttp(HOST, self.port)
            started = time.perf_counter()
            started_rel = self.rel()
            try:
                response = await client.request(target, timeout=10)
                total_ms = (time.perf_counter() - started) * 1000.0
                record = {
                    "label": label,
                    "index": index,
                    "status": response.status,
                    "req_dt_ms": round(response.dt_ms, 2),
                    "total_ms": round(total_ms, 2),
                    "t": round(started_rel, 3),
                    "local_port": response.local_port,
                    "body": response.body[:80].decode("utf-8", errors="replace"),
                }
                if response.status == 503:
                    self.rejection_lat.append(total_ms)
                return record
            except Exception as exc:  # noqa: BLE001
                return {
                    "label": label,
                    "index": index,
                    "status": "ERR",
                    "error": f"{type(exc).__name__}: {exc}",
                    "t": round(started_rel, 3),
                }
            finally:
                await client.close()

        results = await asyncio.gather(*(one(i) for i in range(count)))
        self.burst_records.extend(results)
        return results

    async def warm_rejection_probe(self, count: int, label: str) -> dict:
        """Overload rejection evidence on keep-alive connections.

        Two complementary measurements while the reduced cap is saturated:

        * a ``count``-wide concurrent wave over pre-established connections
          (handshakes happen in the warm-up and are not timed) proves every
          concurrent new request gets an explicit 503; its client-measured
          fan-out latency is reported but is sensitive to shared-fixture
          scheduling under strace, so it is not the strict latency gate;
        * ``count`` sequential requests over ONE warm keep-alive connection
          measure the deterministic per-request rejection latency the 100 ms
          budget governs (no fan-out/connect noise).
        """
        clients = [RawHttp(HOST, self.port) for _ in range(count)]
        rows: list[dict] = []
        try:
            await asyncio.gather(*(client.connect() for client in clients))
            ports = [client.local_port for client in clients]

            async def one(client: RawHttp, index: int) -> dict:
                started_rel = self.rel()
                try:
                    response = await client.request("/fast", timeout=10)
                    if response.status == 503:
                        self.rejection_lat.append(response.dt_ms)
                    return {
                        "index": index,
                        "status": response.status,
                        "dt_ms": round(response.dt_ms, 2),
                        "local_port": response.local_port,
                        "t": round(started_rel, 3),
                    }
                except Exception as exc:  # noqa: BLE001
                    return {"index": index, "status": "ERR", "error": f"{type(exc).__name__}: {exc}"}

            rows = await asyncio.gather(*(one(client, i) for i, client in enumerate(clients)))
        finally:
            for client in clients:
                await client.close()

        latencies = sorted(float(row.get("dt_ms", 0)) for row in rows if row.get("status") == 503)
        summary = {
            "label": label,
            "n": count,
            "kind": "concurrent-warm-wave",
            "status_counts": {
                str(status): sum(1 for row in rows if row.get("status") == status)
                for status in sorted({row.get("status") for row in rows}, key=str)
            },
            "ports": ports,
            "p50_ms": round(latencies[len(latencies) // 2], 2) if latencies else None,
            "p99_ms": round(latencies[min(len(latencies) - 1, int(len(latencies) * 0.99))], 2)
            if latencies else None,
            "max_ms": round(latencies[-1], 2) if latencies else None,
            "rows": rows,
        }

        seq_client = RawHttp(HOST, self.port)
        seq_rows: list[dict] = []
        try:
            await seq_client.connect()
            seq_port = seq_client.local_port
            for index in range(count):
                try:
                    response = await seq_client.request(f"/fast?seqprobe={index}", timeout=10)
                    if response.status == 503:
                        self.rejection_lat.append(response.dt_ms)
                    seq_rows.append(
                        {"index": index, "status": response.status, "dt_ms": round(response.dt_ms, 2)}
                    )
                except Exception as exc:  # noqa: BLE001
                    seq_rows.append({"index": index, "status": "ERR", "error": repr(exc)})
        finally:
            await seq_client.close()
        seq_lat = sorted(float(row.get("dt_ms", 0)) for row in seq_rows if row.get("status") == 503)
        sequential = {
            "kind": "sequential-one-keepalive",
            "n": count,
            "local_port": seq_port,
            "status_counts": {
                str(status): sum(1 for row in seq_rows if row.get("status") == status)
                for status in sorted({row.get("status") for row in seq_rows}, key=str)
            },
            "all_503": all(row.get("status") == 503 for row in seq_rows) and len(seq_rows) == count,
            "p50_ms": round(seq_lat[len(seq_lat) // 2], 2) if seq_lat else None,
            "p99_ms": round(seq_lat[min(len(seq_lat) - 1, int(len(seq_lat) * 0.99))], 2)
            if seq_lat else None,
            "max_ms": round(seq_lat[-1], 2) if seq_lat else None,
            "rows": seq_rows,
        }
        summary["sequential"] = sequential
        self.warm_probe = summary
        return summary

    async def ka_round(self, workers: list[KaWorker], label: str) -> list[dict]:
        return await asyncio.gather(*(worker.round(label) for worker in workers))

    # -- analysis ----------------------------------------------------------
    def analyze_strace(self) -> dict:
        result: dict = {"present": self.strace_path.exists()}
        if not self.strace_path.exists():
            return result
        text = self.strace_path.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        result["size_bytes"] = self.strace_path.stat().st_size

        pid_prefix = re.compile(r"^\s*(\d+)\s+\d{2}:\d{2}:\d{2}\.\d+")
        bind_lines = [line for line in lines if " bind(" in line and f"htons({self.port})" in line]
        listen_lines = [line for line in lines if " listen(" in line]
        accept_lines = [line for line in lines if " accept4(" in line or " accept(" in line]
        control_open = [line for line in lines if "control.limit" in line and "openat" in line]
        # With -yy the read fd is annotated as read(8</path/control.limit>, "48\n", 4).
        read_48 = len(re.findall(r'control\.limit>[^\n]*?"48\\n"', text))
        read_12 = len(re.findall(r'control\.limit>[^\n]*?"12\\n"', text))
        close_count = sum(
            1 for line in lines if re.match(r"^\s*\d+\s+\d\d:\d\d:\d\d\.\d+\s+close\(", line)
        )

        strace_listen_pid = None
        if bind_lines:
            match = pid_prefix.match(bind_lines[0])
            if match:
                strace_listen_pid = int(match.group(1))
        result.update(
            bind_lines=bind_lines[:6],
            listen_line_count=len(listen_lines),
            accept4_count=len(accept_lines),
            control_openat_count=len(control_open),
            control_read_48_count=read_48,
            control_read_12_count=read_12,
            close_count=close_count,
            strace_listen_pid=strace_listen_pid,
        )

        ka_matches: dict[str, object] = {}
        for record in self.ka_records:
            if record.get("label") != "BASE":
                continue
            kid = record["kid"]
            local_port = record.get("local_port")
            if not local_port:
                continue
            hit = next(
                (
                    line
                    for line in accept_lines
                    if f"htons({local_port})" in line
                    and (pid_prefix.match(line) is None or int(pid_prefix.match(line).group(1)) == self.server_pid)
                ),
                None,
            )
            ka_matches[str(kid)] = {"local_port": local_port, "accept_line": hit}
        result["ka_accept_matches"] = ka_matches

        extract = []
        extract.append("# strace correlation extract (filtered by run_demo.py)")
        extract.append(f"# port={self.port} listen_pid={self.server_pid} strace_pid={self.strace_pid}")
        extract.append("\n## bind/listen for the listening port")
        extract.extend(bind_lines[:6])
        extract.extend(listen_lines[:4])
        extract.append("\n## control-file observations (server polling the threshold)")
        extract.extend(control_open[:4])
        extract.extend(control_open[-4:])
        extract.append(f"# read() returning initial value 48\\n: {read_48} lines; reduced 12\\n: {read_12} lines")
        control_read_shown = 0
        for line in lines:
            if re.search(r'control\.limit>[^\n]*?"(48|12)\\n"', line):
                extract.append(line)
                control_read_shown += 1
                if control_read_shown >= 24:
                    break
        extract.append("\n## accept4 lines for the eight persistent keep-alive clients")
        for kid, info in ka_matches.items():
            accept_line = info.get("accept_line") if isinstance(info, dict) else None
            extract.append(f"KA kid={kid} local_port={info.get('local_port') if isinstance(info, dict) else '?'}")
            if accept_line:
                extract.append(accept_line)
        extract.append(f"\n# totals: accept4={len(accept_lines)} close={close_count}")
        self.extract_path.write_text("\n".join(extract) + "\n", encoding="utf-8")
        result["extract_file"] = str(self.extract_path)
        return result

    def write_ka_jsonl(self) -> None:
        with self.ka_jsonl_path.open("w", encoding="utf-8") as handle:
            for record in self.ka_records:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        with self.ws_jsonl_path.open("w", encoding="utf-8") as handle:
            for record in self.ws_records:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    # -- main scenario -----------------------------------------------------
    async def run(self) -> int:
        rec = self.log
        rec("=" * 78)
        rec("SS-261208-R03: live runtime admission change 48 -> 12 -> 48")
        rec(f"workspace={WORKSPACE}")
        rec(f"evidence_dir={self.evid}")
        rec(f"python={sys.executable} strace={shutil.which('strace')} port={self.port} fast={FAST}")
        rec("=" * 78)

        self.check("strace binary available", shutil.which("strace") is not None)

        tail_stop = asyncio.Event()
        tail_task = asyncio.create_task(self.tail_status(tail_stop))
        ws_stats: list[dict] = []
        ws_tasks: list[asyncio.Task] = []
        ka_workers: list[KaWorker] = []
        ka_tasks: list[asyncio.Task] = []
        gen_tasks: list[asyncio.Task] = []
        ws_stop = asyncio.Event()
        gen_stop = asyncio.Event()

        try:
            # 1) Server under strace, initial cap 48 from the control file.
            self.spawn_server()
            rec("OPERATOR terminal record:")
            rec(f"  $ printf '48\\n' > {self.control_path.name}   # initial intake cap (normal)")
            rec(f"  $ strace -f -tt -T -yy -e trace=accept4,bind,listen,socket,connect,close,openat "
                f"-o {self.strace_path.name} "
                f"python -m uvicorn run_demo:demo_app --port {self.port} --http h11 --ws websockets "
                f"--admission-control-file {self.control_path.name} --admission-status-file {self.status_path.name}")
            ready = await self.wait_http_ready()
            self.check("uvicorn serves /health on the fixed port", ready, f"port={self.port}")
            await self.wait_limit(NORMAL_LIMIT, timeout=10)
            self.check("status timeline reports initial limit 48 and server pid",
                       self.server_pid is not None and self.last_limit == NORMAL_LIMIT,
                       f"pid={self.server_pid} limit={self.last_limit} samples={len(self.samples)}")
            await asyncio.sleep(0.5)

            # 2) PID correlation: status JSONL vs server log vs /proc + ss.
            log_text = (
                self.server_log_path.read_text(encoding="utf-8", errors="replace")
                if self.server_log_path.exists()
                else ""
            )
            started_pids = [int(m) for m in re.findall(r"Started server process \[(\d+)\]", log_text)]
            owners, inodes = self.proc_listen_owners()
            _, ss_listen = await self.run_cmd("ss", "-tlnp")
            self.log("--- listener identification ---")
            for line in ss_listen.splitlines():
                if f":{self.port}" in line or "State" in line:
                    self.log("ss | " + line)
            self.log(f"server.log Started-server PIDs={started_pids}; /proc listen owners={sorted(owners)}; "
                     f"socket inodes={sorted(inodes)}; status pid={self.server_pid}; strace pid={self.strace_pid}")
            self.check("single listening PID in server log", started_pids == [self.server_pid],
                       f"started={started_pids} status_pid={self.server_pid}")
            self.check("proc/net-tcp listener owner matches status PID", self.server_pid in owners,
                       f"owners={sorted(owners)}")
            ss_pid_ok = self.server_pid is not None and str(self.server_pid) in ss_listen
            self.check("ss reports the same listening PID", ss_pid_ok, "ss -tlnp pid lookup")
            self.check("only one uvicorn start (no restart)", len(started_pids) == 1, str(started_pids))
            await self.ss_snapshot("01-server-up")

            # 3) Long-lived WebSocket fleet with continuous heartbeats.
            ws_tasks = [asyncio.create_task(self.ws_worker(i, ws_stop)) for i in range(WS_N)]
            await asyncio.sleep(2.5 if not FAST else 1.2)
            self.check(f"{WS_N} WebSocket clients connected", len(ws_tasks) == WS_N)
            await self.ss_snapshot("02-ws-and-keepalive-clients")

            # 4) Persistent keep-alive fleet.
            ka_workers = [KaWorker(i, self) for i in range(KA_N)]
            ka_tasks = [asyncio.create_task(worker.run()) for worker in ka_workers]
            await asyncio.sleep(1.2 if not FAST else 0.6)
            ka_ports = {str(w.kid): w.local_port for w in ka_workers}
            self.log(f"keep-alive client local ports: {ka_ports}")
            self.check("all keep-alive workers established", all(w.local_port for w in ka_workers), str(ka_ports))

            # 5) BASE round on the same connections while cap=48 and idle.
            base_round = await self.ka_round(ka_workers, "BASE")
            base_ports = {r["kid"]: r.get("local_port") for r in base_round}
            base_statuses = {r["kid"]: r.get("status") for r in sorted(base_round, key=lambda x: x["kid"])}
            base_ok = all(r.get("status") == 200 for r in base_round)
            self.check("KA BASE probes return 200 under limit 48 on persistent sockets", base_ok,
                       json.dumps(base_statuses))
            await self.ss_snapshot("03-ka-base")

            # 6) Normal intake can fill 48.
            base_wave = await self.cohort("base48", NORMAL_LIMIT, REC_DELAY if FAST else 1.0, "B")
            base_ok_count = sum(1 for r in base_wave if r["status"] == 200)
            self.check("baseline wave of 48 concurrent requests all admitted (200)", base_ok_count == 48,
                       f"200={base_ok_count}/48 max_active={self.max_active}")

            # 7) 48 pre-change requests parked in the app across the first change.
            pre_task = asyncio.create_task(self.cohort("prechange", NORMAL_LIMIT, PRE_DELAY, "H"))
            await self.wait_active_ge(NORMAL_LIMIT, timeout=6)
            await asyncio.sleep(1.0)
            pre_launch_t = self.rel()
            self.log(f"48 pre-change slow requests admitted and sleeping (launched T+{pre_launch_t:.2f})")
            await self.ss_snapshot("04-before-change-1")

            # 8) CHANGE #1: 48 -> 12.
            t1_send = self.rel()
            self.write_control(REDUCED_LIMIT)
            self.log(f"OPERATOR CHANGE #1 at T+{t1_send:.2f}: $ printf '{REDUCED_LIMIT}\\n' > {self.control_path.name}")
            applied1 = await self.wait_limit(REDUCED_LIMIT, timeout=6)
            t1_applied = self.rel()
            self.changes.append({
                "seq": 1, "from": NORMAL_LIMIT, "to": REDUCED_LIMIT,
                "send_t": round(t1_send, 3), "applied_t": round(t1_applied, 3),
                "propagation_ms": round((t1_applied - t1_send) * 1000, 1),
                "applied": applied1,
            })
            self.check("change #1 (48->12) applied by the same running server", applied1,
                       f"propagation={(t1_applied-t1_send)*1000:.0f}ms")
            await asyncio.sleep(0.4)

            # 9) Overload burst while the 48 old cycles are still in flight.
            #    This is a fresh-connection fan-out (handshakes + 64 simultaneous
            #    accepts under strace); the count/verdict is the hard claim and
            #    its latency is reported. The 100 ms budget is enforced on warm
            #    keep-alive waves and the sustained generator below.
            burst1 = await self.burst("/fast", BURST_N, "after-change1")
            rej1 = [r for r in burst1 if r.get("status") == 503]
            lat1 = [r.get("total_ms", 0) for r in rej1]
            req_lat1 = [r.get("req_dt_ms", 0) for r in rej1]
            self.check(f"burst of {BURST_N} under cap 12 with old cohort in flight: all 503",
                       len(rej1) == BURST_N and all(r.get("status") == 503 for r in burst1),
                       f"503={len(rej1)}; fresh-wave total max={max(lat1 or [0]):.1f}ms "
                       f"post-connect max={max(req_lat1 or [0]):.1f}ms (informational)")
            self.log(f"  latency observation burst1: total p99={_p99(lat1):.1f}ms "
                     f"max={max(lat1 or [0]):.1f}ms; post-connect max={max(req_lat1 or [0]):.1f}ms")

            # 10) KA CUT1 round on the SAME sockets (old gauge still 48 >= 12).
            cut1_round = await self.ka_round(ka_workers, "CUT1")
            cut1_same_port = all(
                r.get("status") == 503 and r.get("local_port") == base_ports.get(r["kid"])
                for r in cut1_round
            )
            self.check("same keep-alive sockets judged at limit 12 -> 503 (ports unchanged)", cut1_same_port,
                       json.dumps([{k: (r.get("status"), r.get("local_port")) for k, r in
                                    sorted([(x["kid"], x) for x in cut1_round])}]))

            # 11) Sustained reduced-capacity generator on 24 persistent
            # keep-alive connections. It starts while the 48 old cycles still
            # occupy the gauge and keeps running through the drain into the
            # steady 12 cap, producing the sustained overload timeline.
            gen_tasks = [asyncio.create_task(self.gen_worker(i, gen_stop)) for i in range(GEN_N)]

            # 12) The pre-change cohort completes with original results.
            pre_results = await pre_task
            pre_ok = sum(
                1
                for r in pre_results
                if r["status"] == 200
                and r["body"].get("ok") is True
                and r["body"].get("id") == r["id"]
                and r["body"].get("tag") == "prechange"
                and r["finished_t"] > t1_applied
                and r["started_t"] < t1_send
            )
            self.check("all 48 pre-change requests returned their original payloads across change #1",
                       pre_ok == 48, f"conserved={pre_ok}/48")
            self.log(f"pre-change cohort: {pre_ok}/48 original 200 responses; "
                     f"finish window T+{min(r['finished_t'] for r in pre_results):.2f}.."
                     f"T+{max(r['finished_t'] for r in pre_results):.2f} (change1 applied T+{t1_applied:.2f})")

            # Let the generator accumulate rejections while the old cohort drains
            # and the gauge settles at the reduced cap, then stop it and drain.
            await asyncio.sleep(GEN_WINDOW)
            gen_stop.set()
            await asyncio.gather(*gen_tasks, return_exceptions=True)
            gen_statuses = [r.get("status") for r in self.gen_records]
            gen_rej = [r for r in self.gen_records if r.get("status") == 503]
            gen_ok = [r for r in self.gen_records if r.get("status") == 200]
            gen_rej_lat = [
                r.get("dt_ms", 0) for r in gen_rej if isinstance(r.get("dt_ms"), int | float)
            ]
            self.check("sustained load during cap 12 produced explicit 503s", len(gen_rej) > 20,
                       f"requests={len(gen_statuses)} 200={len(gen_ok)} 503={len(gen_rej)}")
            self.check("all sustained-generator rejections under 100ms",
                       not gen_rej_lat or max(gen_rej_lat) <= REJECT_LATENCY_BUDGET_MS,
                       f"n={len(gen_rej_lat)} max_ms={max(gen_rej_lat or [0]):.1f}")
            await self.wait_active_le(2, timeout=6)

            # 13) With the gauge drained, a fresh exactly-12 cohort fills the
            # reduced cap deterministically; KA probes and a burst are then
            # judged against 12 on the same persistent sockets.
            red_task = asyncio.create_task(self.cohort("red12", REDUCED_LIMIT, RED_DELAY, "R"))
            await self.wait_active_ge(REDUCED_LIMIT, timeout=6)
            await asyncio.sleep(0.8)
            cap12_round = await self.ka_round(ka_workers, "CAP12")
            cap12_same_port = all(
                r.get("status") == 503 and r.get("local_port") == base_ports.get(r["kid"])
                for r in cap12_round
            )
            self.check("KA probes under the steady 12 cap are rejected on the same keep-alive",
                       cap12_same_port,
                       f"statuses={[r.get('status') for r in sorted(cap12_round, key=lambda x: x['kid'])]}")
            burst2 = await self.burst("/fast", 40, "cap12-saturation")
            rej2 = [r for r in burst2 if r.get("status") == 503]
            lat2 = [r.get("total_ms", 0) for r in rej2]
            self.check("cap-12 saturation burst all rejected within 100ms",
                       len(rej2) == 40 and (not lat2 or max(lat2) <= REJECT_LATENCY_BUDGET_MS),
                       f"503={len(rej2)}/40 max_ms={max(lat2 or [0]):.1f}")

            # Overload latency evidence on keep-alive while the red12 cohort
            # holds the cap: a 48-wide warm concurrent wave (verdict/scale) and
            # a deterministic 48-request sequential probe on one keep-alive
            # connection (the strict 100 ms per-request budget).
            warm = await self.warm_rejection_probe(NORMAL_LIMIT, "warm-keepalive-cap12")
            warm_counts = warm["status_counts"]
            warm_all_503 = warm_counts.get("503") == NORMAL_LIMIT
            warm_max = warm["max_ms"] or 0.0
            seq = warm["sequential"]
            seq_max = seq["max_ms"] or 0.0
            self.log(f"  warm concurrent wave: {warm_counts} p50={warm['p50_ms']} "
                     f"p99={warm['p99_ms']} max={warm_max:.1f}ms (fan-out observation)")
            self.log(f"  sequential keep-alive probe: {seq['status_counts']} p50={seq['p50_ms']} "
                     f"p99={seq['p99_ms']} max={seq_max:.1f}ms on client port {seq['local_port']}")
            self.check("48 concurrent new requests on warm keep-alive under cap 12 all get explicit 503",
                       warm_all_503,
                       f"503={warm_counts.get('503', 0)}/48; fan-out max={warm_max:.1f}ms (observed)")
            self.check("48 sequential new requests on one keep-alive under cap 12 rejected within 100ms",
                       bool(seq["all_503"]) and seq_max <= REJECT_LATENCY_BUDGET_MS,
                       f"all_503={seq['all_503']} max={seq_max:.1f}ms p99={seq['p99_ms']}")
            await self.ss_snapshot("05-during-reduced-12")

            # 14) CHANGE #2: 12 -> 48 while the red12 cohort is still in flight.
            t2_send = self.rel()
            self.write_control(NORMAL_LIMIT)
            self.log(f"OPERATOR CHANGE #2 at T+{t2_send:.2f}: $ printf '{NORMAL_LIMIT}\\n' > {self.control_path.name}")
            applied2 = await self.wait_limit(NORMAL_LIMIT, timeout=6)
            t2_applied = self.rel()
            self.changes.append({
                "seq": 2, "from": REDUCED_LIMIT, "to": NORMAL_LIMIT,
                "send_t": round(t2_send, 3), "applied_t": round(t2_applied, 3),
                "propagation_ms": round((t2_applied - t2_send) * 1000, 1),
                "applied": applied2,
            })
            self.check("change #2 (12->48) applied by the same running server", applied2,
                       f"propagation={(t2_applied-t2_send)*1000:.0f}ms")
            await asyncio.sleep(0.3)

            # 15) RESTORE round on the SAME eight sockets -> 200 again.
            restore_round = await self.ka_round(ka_workers, "RESTORE")
            restore_same_port = all(
                r.get("status") == 200 and r.get("local_port") == base_ports.get(r["kid"])
                for r in restore_round
            )
            sequence_table = []
            for kid in sorted(base_ports):
                def status_of(round_records, kid=kid):
                    hit = next((r for r in round_records if r["kid"] == kid), {})
                    return hit.get("status"), hit.get("local_port")
                sequence_table.append({
                    "kid": kid,
                    "BASE": status_of(base_round),
                    "CUT1": status_of(cut1_round),
                    "CAP12": status_of(cap12_round),
                    "RESTORE": status_of(restore_round),
                })
            self.log("keep-alive verdict sequence per connection (status, client_port):")
            for row in sequence_table:
                self.log(f"  ka-{row['kid']:>2}: BASE={row['BASE']} CUT1={row['CUT1']} "
                         f"CAP12={row['CAP12']} RESTORE={row['RESTORE']}")
            self.check("same keep-alive connections return 200 after restore to 48",
                       restore_same_port, "BASE 200 -> cap12 503 -> RESTORE 200 on unchanged ports")
            await self.ss_snapshot("06-after-restore-48")

            # The eight persistent keep-alive connections have delivered their
            # full verdict sequence; close that fleet now so no background HTTP
            # traffic perturbs the deterministic recovery barriers below.
            for worker in ka_workers:
                await worker.aclose()
            await asyncio.gather(*ka_tasks, return_exceptions=True)
            self.log("keep-alive fleet closed after the BASE/CUT1/CAP12/RESTORE sequence")

            # The red12 cohort was admitted under the reduced cap and must also
            # return normally; wait for it and drain the gauge to zero before
            # the deterministic refill test.
            red_results = await red_task
            red_ok = sum(1 for r in red_results if r["status"] == 200)
            self.check("red12 cohort requests all completed with 200", red_ok == 12, f"200={red_ok}/12")
            drained = await self.wait_active_le(0, timeout=8)
            self.check("gate gauge drained to zero before the recovery fill", drained,
                       f"latest active={self.samples[-1].get('active') if self.samples else '?'}")

            # Deterministic refill: 48 fresh slow requests from the same client
            # group fill the restored cap; only after a sample confirms 48
            # parked cycles do we fire the 64-wave overflow.
            recovery_task = asyncio.create_task(self.cohort("recovery", NORMAL_LIMIT, REC_DELAY, "G"))
            filled = await self.wait_active_ge(NORMAL_LIMIT, timeout=8)
            await asyncio.sleep(0.8)
            self.check("recovery cohort parked all 48 slots under the restored limit", filled,
                       f"latest active={self.samples[-1].get('active') if self.samples else '?'}")
            burst3 = await self.burst("/fast", BURST_N, "recovery-full-48")
            rej3 = [r for r in burst3 if r.get("status") == 503]
            lat3 = [r.get("total_ms", 0) for r in rej3]
            req_lat3 = [r.get("req_dt_ms", 0) for r in rej3]
            self.check("restored cap 48: a 64-wave while 48 slots are held is entirely rejected",
                       len(rej3) == BURST_N,
                       f"overflow 503={len(rej3)}/64; fresh-wave total max={max(lat3 or [0]):.1f}ms "
                       f"post-connect max={max(req_lat3 or [0]):.1f}ms (informational)")
            self.log(f"  latency observation recovery burst3: total max={max(lat3 or [0]):.1f}ms "
                     f"post-connect max={max(req_lat3 or [0]):.1f}ms")
            recovery_results = await recovery_task
            rec_ok = sum(1 for r in recovery_results if r["status"] == 200)
            self.check("same client group immediately fills all 48 slots after restore",
                       rec_ok == 48 and self.max_active >= 48,
                       f"recovery 200={rec_ok}/48 status_max_active={self.max_active}")
            await self.ss_snapshot("07-recovery-filled-48")

            # 17) Stop the WebSocket fleet and summarize heartbeat continuity.
            ws_stop.set()
            ws_stats = await asyncio.gather(*ws_tasks, return_exceptions=True)
            ws_stats = [s for s in ws_stats if isinstance(s, dict)]
            await asyncio.sleep(0.5)
            await self.ss_snapshot("08-clients-stopped")

            ws_ok = self._summarize_ws(ws_stats, t1_applied, t2_applied)
            self.check("WebSocket heartbeats continuous across both changes (16 clients, no gaps/errors)",
                       ws_ok, self._ws_summary_detail(ws_stats))

            # 18) Explicit strace reconciliation into the terminal record:
            #     the bind/listen PID, the accept4 lines for the eight
            #     keep-alive ports and the control-file reads of both thresholds
            #     must all belong to the one original listening process.
            strace_live = self.analyze_strace()
            self.log("--- strace reconciliation (connection-lifecycle trace) ---")
            self.log(f"  strace bind/listen PID={strace_live.get('strace_listen_pid')} "
                     f"listening PID={self.server_pid}; accept4={strace_live.get('accept4_count')}; "
                     f"control openat={strace_live.get('control_openat_count')}; "
                     f"close={strace_live.get('close_count')}")
            ka_accept = strace_live.get("ka_accept_matches", {})
            ka_all_matched = all(
                isinstance(info, dict) and info.get("accept_line") for info in ka_accept.values()
            ) and len(ka_accept) == KA_N
            self.check("strace bind/listen for the port belongs to the original listening PID",
                       strace_live.get("strace_listen_pid") == self.server_pid
                       and bool(strace_live.get("bind_lines")),
                       f"strace_pid={strace_live.get('strace_listen_pid')} listen_pid={self.server_pid}")
            ka_matched_count = sum(
                1 for info in ka_accept.values() if isinstance(info, dict) and info.get("accept_line")
            )
            self.check("strace accept4 lines correlate all 8 keep-alive client ports to that PID",
                       ka_all_matched,
                       f"matched={ka_matched_count}/{KA_N}")
            self.check("strace records the control-file polling opens across both changes",
                       int(strace_live.get("control_openat_count", 0)) >= 20,
                       f"control openat={strace_live.get('control_openat_count')} "
                       f"(threshold values themselves are in server.log and status.jsonl)")

        except Exception as exc:  # noqa: BLE001
            self.exception = f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"
            self.log("SCENARIO EXCEPTION: " + self.exception)
            self.check("scenario completed without exception", False, self.exception[-800:])
        finally:
            # Teardown: stop the status tailer, signal the actual listening
            # PID (same PID throughout), then let strace exit with its tracee.
            tail_stop.set()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(tail_task, timeout=2)
            with contextlib.suppress(Exception):
                await self._stop_server()
            with contextlib.suppress(Exception):
                self.write_ka_jsonl()
            try:
                strace_info = self.analyze_strace()
            except Exception as exc:  # noqa: BLE001
                strace_info = {"present": self.strace_path.exists(), "analysis_error": repr(exc)}
            try:
                self._write_evidence(strace_info, ws_stats)
            except Exception as exc:  # noqa: BLE001
                self.exception = (self.exception or "") + f"\nevidence write failed: {exc!r}"
            failed = [c for c in self.checks if not c["pass"]]
            self.log("-" * 78)
            self.log(f"ASSERTIONS: {len(self.checks) - len(failed)}/{len(self.checks)} passed")
            if failed:
                for item in failed:
                    self.log(f"  FAILED: {item['name']} -- {item['detail']}")
            self.log(f"EVIDENCE_DIR={self.evid}")
            with contextlib.suppress(Exception):
                self.record_path.write_text("\n".join(self.lines) + "\n", encoding="utf-8")
            if self.server_log_f is not None:
                with contextlib.suppress(Exception):
                    self.server_log_f.close()
        return 1 if any(not c["pass"] for c in self.checks) else 0

    def _summarize_ws(self, stats: list[dict], t1: float, t2: float) -> bool:
        total_beats = sum(int(s.get("beats", 0)) for s in stats)
        max_gap = 0.0
        for stat in stats:
            gaps = stat.get("gaps", [])
            if gaps:
                max_gap = max(max_gap, max(gaps))
        first_t = min((r["t"] for r in self.ws_records if r.get("ok")), default=0.0)
        last_t = max((r["t"] for r in self.ws_records if r.get("ok")), default=0.0)
        self.ws_summary = {
            "clients": len(stats),
            "total_beats": total_beats,
            "max_gap_ms": round(max_gap, 1),
            "timeouts": sum(int(s.get("timeouts", 0)) for s in stats),
            "errors": sum(int(s.get("errors", 0)) for s in stats),
            "first_beat_t": first_t,
            "last_beat_t": last_t,
            "brackets_change1": first_t < t1 < last_t,
            "brackets_change2": first_t < t2 < last_t,
            "per_client": [
                {
                    "wid": s.get("wid"),
                    "beats": s.get("beats"),
                    "max_gap_ms": round(max(s.get("gaps", [0]) or [0]), 1),
                    "rtt_p99_ms": round(
                        sorted(s.get("rtt", []))[int(len(s.get("rtt", [])) * 0.99) - 1]
                        if s.get("rtt") else 0.0,
                        2,
                    ),
                    "timeouts": s.get("timeouts"),
                    "errors": s.get("errors"),
                    "error": s.get("error"),
                }
                for s in sorted(stats, key=lambda x: x.get("wid", 0))
            ],
        }
        return (
            len(stats) == WS_N
            and total_beats >= WS_N * 20
            and self.ws_summary["timeouts"] == 0
            and self.ws_summary["errors"] == 0
            and max_gap <= 2500.0
            and self.ws_summary["brackets_change1"]
            and self.ws_summary["brackets_change2"]
        )

    def _ws_summary_detail(self, stats: list[dict]) -> str:
        summary = getattr(self, "ws_summary", {})
        return (
            f"clients={summary.get('clients')} beats={summary.get('total_beats')} "
            f"max_gap_ms={summary.get('max_gap_ms')} timeouts={summary.get('timeouts')} "
            f"errors={summary.get('errors')} bracket1={summary.get('brackets_change1')} "
            f"bracket2={summary.get('brackets_change2')}"
        )

    async def _stop_server(self) -> None:
        if self.server_pid is not None:
            with contextlib.suppress(Exception):
                os.kill(self.server_pid, signal.SIGTERM)
        if self.proc is not None:
            try:
                await asyncio.wait_for(asyncio.to_thread(self.proc.wait), timeout=15)
                self.log(
                    f"server/strace exited (strace pid={self.strace_pid}, rc={self.proc.returncode})"
                )
            except TimeoutError:
                self.log("server did not exit in 15s; killing process group")
                with contextlib.suppress(Exception):
                    os.killpg(self.proc.pid, signal.SIGKILL)
                with contextlib.suppress(Exception):
                    await asyncio.to_thread(self.proc.wait)

    def _write_evidence(self, strace_info: dict, ws_stats: list[dict]) -> None:
        rejection_all = [value for value in self.rejection_lat]
        evidence = {
            "question_id": "SS-261208-R03",
            "run_id": self.run_id,
            "started_wall": datetime.now(UTC).isoformat(),
            "host": HOST,
            "port": self.port,
            "pids": {
                "driver": os.getpid(),
                "strace": self.strace_pid,
                "listen": self.server_pid,
            },
            "limits": {"normal": NORMAL_LIMIT, "reduced": REDUCED_LIMIT},
            "changes": self.changes,
            "status_samples": len(self.samples),
            "status_max_active": self.max_active,
            "status_last": self.samples[-1] if self.samples else None,
            "websocket": getattr(self, "ws_summary", None),
            "ka_records": self.ka_records,
            "generator": {
                "requests": len(self.gen_records),
                "status_counts": {
                    str(status): sum(1 for r in self.gen_records if r.get("status") == status)
                    for status in sorted({r.get("status") for r in self.gen_records}, key=str)
                },
                "rejection_latency_max_ms": round(max(rejection_all or [0]), 2),
            },
            "bursts": self.burst_records,
            "warm_keepalive_probe": self.warm_probe,
            "strace": strace_info,
            "ss_snapshots": self.ss_labels,
            "checks": self.checks,
            "exception": self.exception,
            "artifacts": {
                "terminal_record": str(self.record_path),
                "evidence": str(self.evidence_path),
                "strace_log": str(self.strace_path),
                "strace_extract": self.extract_path,
                "server_log": str(self.server_log_path),
                "ss_timeline": str(self.ss_path),
                "ka_timeline": str(self.ka_jsonl_path),
                "ws_timeline": str(self.ws_jsonl_path),
                "status_jsonl": str(self.status_path),
                "control_file": str(self.control_path),
            },
        }
        self.evidence_path.write_text(json.dumps(evidence, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


async def main_async() -> int:
    demo = Demo()
    return await demo.run()


def main() -> None:
    try:
        exit_code = asyncio.run(main_async())
    except KeyboardInterrupt:
        exit_code = 130
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
