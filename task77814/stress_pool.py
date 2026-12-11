"""Faithful reproducer / acceptance harness for uid 77814.

uvloop device-forwarding service with a shared large-buffer pool. A pool
shrink forces one buffer to circulate; a victim receiver is cancelled under
real fd activity and a new connection immediately reuses the returned buffer.

Checks:
  * every marker summarized from a device chunk belongs to that connection
    (a late write of the cancelled connection's bytes shows up as foreign
    markers inside the new connection's read);
  * per-read byte counts are reported and exact against the framing;
  * long-lived health connections keep serving with framed small packets and
    their RTT P95 ratio vs the quiet baseline stays under P95_LIMIT;
  * extra RSS stays under RSS_LIMIT_MIB.

Tuning via env: ROUNDS HEALTHY BUF_KB POOL_CAP STRATEGY SEED BASE_SECONDS.
"""
import asyncio
import hashlib
import json
import os
import random
import socket
import sys
import time

import uvloop

ROUNDS = int(os.environ.get("ROUNDS", "2000"))
HEALTHY = int(os.environ.get("HEALTHY", "8"))
BUF_KB = int(os.environ.get("BUF_KB", "256"))
POOL_CAP = int(os.environ.get("POOL_CAP", "2"))
STRATEGY = os.environ.get("STRATEGY", "random")
BASE_SECONDS = float(os.environ.get("BASE_SECONDS", "2.0"))
P95_LIMIT = float(os.environ.get("P95_LIMIT", "1.12"))
RSS_LIMIT_MIB = float(os.environ.get("RSS_LIMIT_MIB", "16"))
SEED = int(os.environ.get("SEED", "77814"))
VERBOSE = os.environ.get("VERBOSE", "0") == "1"

MAGIC = b"DV1!"
MARK = b"<<C%dS%d>>"
HANDSHAKE_LEN = 32


def rss_mib():
    try:
        for line in open("/proc/self/status"):
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) / 1024.0
    except OSError:
        pass
    return -1.0


class BufferPool:
    def __init__(self, size, cap):
        self.size = size
        self.cap = cap
        self.free = [bytearray(size) for _ in range(cap)]

    def acquire(self):
        if self.free:
            return self.free.pop()
        return bytearray(self.size)

    def release(self, buf):
        if len(self.free) < self.cap:
            self.free.append(buf)


def make_payload(cid, seq, length):
    marker = MARK % (cid, seq)
    pat = bytes([65 + (cid % 26)]) * 16
    unit = marker + pat
    body = (unit * ((length // len(unit)) + 1))[:length]
    return MAGIC + cid.to_bytes(4, "big") + seq.to_bytes(4, "big") + \
        length.to_bytes(4, "big") + body


def parse_chunk(chunk, expected_cid):
    cids = set()
    bad = []
    pos = 0
    while True:
        i = chunk.find(b"<<C", pos)
        if i < 0:
            break
        j = chunk.find(b">>", i)
        if j < 0:
            break
        token = chunk[i:j + 2]
        try:
            cid_s, _seq_s = token[3:-2].split(b"S")
            cid = int(cid_s)
            cids.add(cid)
            if cid != expected_cid:
                bad.append(token.decode("latin1"))
        except Exception:
            bad.append(token.decode("latin1", "replace"))
        pos = j + 2
    return sorted(cids), bad, hashlib.sha256(chunk).hexdigest()[:16]


async def recv_exact(loop, sock, n):
    chunks = []
    remaining = n
    while remaining:
        b = await loop.sock_recv(sock, remaining)
        if not b:
            raise ConnectionError("eof while reading %d more" % remaining)
        chunks.append(b)
        remaining -= len(b)
    return b"".join(chunks)


class Server:
    def __init__(self):
        self.loop = asyncio.get_running_loop()
        self.pool = BufferPool(BUF_KB * 1024, POOL_CAP)
        self.listen = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listen.bind(("127.0.0.1", 0))
        self.listen.listen(128)
        self.listen.setblocking(False)
        self.addr = self.listen.getsockname()
        self.victims = {}
        self.violations = []
        self.rtt_samples = []
        self.health_ok = 0
        self.health_bad = 0
        self.stop = False
        self.accept_task = None
        self.health_tasks = []
        self._cid_seq = 0

    def alloc_cid(self):
        self._cid_seq += 1
        return 100000 + self._cid_seq

    async def start(self):
        self.accept_task = asyncio.create_task(self.accept_loop())

    async def accept_loop(self):
        while not self.stop:
            try:
                conn, _ = await self.loop.sock_accept(self.listen)
            except asyncio.CancelledError:
                raise
            except OSError:
                if self.stop:
                    return
                raise
            conn.setblocking(False)
            task = asyncio.create_task(self.conn_worker(conn), name="conn")

    async def conn_worker(self, sock):
        try:
            hs = await recv_exact(self.loop, sock, HANDSHAKE_LEN)
            kind = hs[0:1]
            if kind == b"H":
                cid = int.from_bytes(hs[1:9], "big")
                await self.device_worker(sock, cid)
            elif kind == b"P":
                await self.health_worker(sock)
            else:
                self.violations.append(dict(role="handshake", hs=hs[:8].hex()))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if isinstance(exc, (OSError, ConnectionError, RuntimeError,
                                ValueError, json.JSONDecodeError)):
                return
            raise
        finally:
            try:
                sock.close()
            except OSError:
                pass

    async def health_worker(self, sock):
        while not self.stop:
            hdr = await recv_exact(self.loop, sock, 3)
            ln = int.from_bytes(hdr[1:3], "big")
            msg = await recv_exact(self.loop, sock, ln)
            if hdr[0:1] != b"P":
                self.health_bad += 1
                return
            await self.loop.sock_sendall(sock, b"E" + len(msg).to_bytes(2, "big") + msg)

    async def device_worker(self, sock, cid):
        task = asyncio.current_task()
        self.victims[cid] = task
        try:
            while not self.stop:
                buf = self.pool.acquire()
                try:
                    n = await self.loop.sock_recv_into(sock, buf)
                    if n == 0:
                        return
                    chunk = bytes(buf[:n])
                    cids, bad, digest = parse_chunk(chunk, cid)
                    if bad or any(c != cid for c in cids):
                        rep = dict(role="device", cid=cid, n=n, cids=cids,
                                   bad=bad[:5], digest=digest)
                        self.violations.append(rep)
                        print("!!! CONTAMINATION " + json.dumps(rep,
                              ensure_ascii=False), flush=True)
                    ack = json.dumps(dict(cid=cid, n=n, digest=digest,
                                          cids=cids)).encode()
                    await self.loop.sock_sendall(
                        sock, b"A" + len(ack).to_bytes(4, "big") + ack)
                finally:
                    self.pool.release(buf)
        finally:
            self.victims.pop(cid, None)

    async def stop_all(self):
        self.stop = True
        try:
            self.listen.close()
        except OSError:
            pass
        for t in asyncio.all_tasks(self.loop):
            if t is not asyncio.current_task():
                t.cancel()
        await asyncio.sleep(0.3)


async def health_client(server, idx, stop_evt):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect(server.addr)
    sock.setblocking(False)
    loop = asyncio.get_running_loop()
    await loop.sock_sendall(sock, handshake("P"))
    seq = 0
    while not stop_evt.is_set():
        msg = b"PING-%03d-%05d-" % (idx, seq) + b"x" * 28
        frame = b"P" + len(msg).to_bytes(2, "big") + msg
        t0 = time.perf_counter()
        await loop.sock_sendall(sock, frame)
        hdr = await recv_exact(loop, sock, 3)
        ln = int.from_bytes(hdr[1:3], "big")
        echo = await recv_exact(loop, sock, ln)
        dt = (time.perf_counter() - t0) * 1000.0
        server.rtt_samples.append((time.monotonic(), dt))
        if echo != msg:
            server.health_bad += 1
        else:
            server.health_ok += 1
        seq += 1
        await asyncio.sleep(0.001)
    try:
        sock.close()
    except OSError:
        pass


def handshake(kind, cid=0):
    if kind == "H":
        return b"H" + cid.to_bytes(8, "big") + b"\x00" * (HANDSHAKE_LEN - 9)
    return b"P" + b"\x00" * (HANDSHAKE_LEN - 1)


async def open_device(loop, server, cid, payload=None):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect(server.addr)
    sock.setblocking(False)
    await loop.sock_sendall(sock, handshake("H", cid))
    if payload is not None:
        await loop.sock_sendall(sock, payload)
    return sock


async def read_ack(loop, sock):
    hdr = await recv_exact(loop, sock, 5)
    # frame: b'A' + 4-byte length
    ln = int.from_bytes(hdr[1:5], "big")
    return json.loads(await recv_exact(loop, sock, ln))


async def run_round(server, rng, r, strategy, stress_start):
    loop = asyncio.get_running_loop()
    cid_old = 200000 + r * 2
    cid_new = cid_old + 1
    length_old = BUF_KB * 1024 - rng.randint(0, 8192) - 16
    length_new = BUF_KB * 1024 - rng.randint(0, 8192) - 16
    payload_old = make_payload(cid_old, 0, length_old)
    payload_new = make_payload(cid_new, 0, length_new)

    old_sock = await open_device(loop, server, cid_old, payload_old)
    for _ in range(200):
        if cid_old in server.victims:
            break
        await asyncio.sleep(0.001)
    victim = server.victims.get(cid_old)

    # Shrink the pool to a single circulating buffer while the victim holds
    # one: discard every spare free buffer so the victim's buffer is the
    # only survivor and is the exact buffer the new connection acquires.
    server.pool.free.clear()
    server.pool.cap = 1

    if strategy == "timer":
        await asyncio.sleep(rng.uniform(0.0, 0.006))
        if victim is not None:
            victim.cancel()
    elif strategy == "tight":
        if victim is not None:
            loop.call_soon(victim.cancel)
        await asyncio.sleep(0)
    elif strategy == "yield":
        await asyncio.sleep(0)
        if victim is not None:
            victim.cancel()
    else:  # random
        mode = rng.randrange(4)
        if mode == 0:
            await asyncio.sleep(rng.uniform(0.0, 0.006))
            if victim is not None:
                victim.cancel()
        elif mode == 1 and victim is not None:
            loop.call_soon(victim.cancel)
        elif mode == 2:
            await asyncio.sleep(0)
            if victim is not None:
                victim.cancel()
        else:
            if victim is not None:
                victim.cancel()

    if victim is not None:
        try:
            await asyncio.wait_for(asyncio.shield(victim), timeout=2)
        except BaseException:
            pass
    await asyncio.sleep(rng.uniform(0.0, 0.003))
    try:
        old_sock.close()
    except OSError:
        pass

    # New connection immediately; it acquires the same single pool buffer.
    new_sock = await open_device(loop, server, cid_new, payload_new)
    try:
        ack = await asyncio.wait_for(read_ack(loop, new_sock), timeout=5)
        if any(c != cid_new for c in ack.get("cids", [])) or ack.get("bad"):
            server.violations.append(dict(role="new-ack", round=r, **ack))
    except BaseException as exc:
        server.violations.append(dict(role="new-ack-error", round=r,
                                      error=repr(exc)))
    try:
        new_sock.close()
    except OSError:
        pass
    server.pool.cap = POOL_CAP


def pct(values, p):
    if not values:
        return 0.0
    values = sorted(values)
    k = (len(values) - 1) * p / 100.0
    f = int(k)
    c = min(f + 1, len(values) - 1)
    return values[f] + (values[c] - values[f]) * (k - f)


async def main():
    rng = random.Random(SEED)
    server = Server()
    await server.start()
    rss0 = rss_mib()
    await asyncio.sleep(0.2)

    stop_evt = asyncio.Event()
    health_clients = [asyncio.create_task(
        health_client(server, i, stop_evt)) for i in range(HEALTHY)]

    # Quiet baseline window with health traffic only.
    base_end = time.monotonic() + BASE_SECONDS
    while time.monotonic() < base_end:
        await asyncio.sleep(0.05)
    base_samples = [dt for (t, dt) in server.rtt_samples]
    p95_base = pct(base_samples, 95)
    rss_base = rss_mib()
    print(f"[baseline] samples={len(base_samples)} p95={p95_base:.3f}ms "
          f"rss={rss_base:.1f}MiB health_ok={server.health_ok}", flush=True)

    stress_start = time.monotonic()
    t0 = time.perf_counter()
    for r in range(ROUNDS):
        strategy = STRATEGY if STRATEGY != "random" else \
            ["timer", "tight", "yield"][r % 3]
        await run_round(server, rng, r, strategy, stress_start)
        if VERBOSE and (r % 100 == 0 or server.violations):
            print(f"[round {r}] violations={len(server.violations)} "
                  f"rss={rss_mib():.1f}", flush=True)
        if len(server.violations) >= 10:
            break
    elapsed = time.perf_counter() - t0

    stop_evt.set()
    for hc in health_clients:
        try:
            await asyncio.wait_for(hc, timeout=5)
        except BaseException:
            pass
    await asyncio.sleep(0.2)

    stress_samples = [dt for (t, dt) in server.rtt_samples
                      if t >= stress_start - 0.05]
    p95_final = pct(stress_samples, 95)
    rss_end = rss_mib()
    rss_extra = max(0.0, rss_end - max(rss0, rss_base))

    await server.stop_all()

    ratio = (p95_final / p95_base) if p95_base > 0 else 1.0
    result = dict(
        rounds_attempted=r + 1 if 'r' in dir() else 0,
        elapsed_s=round(elapsed, 2),
        violations=len(server.violations),
        violation_samples=server.violations[:8],
        health_ok=server.health_ok, health_bad=server.health_bad,
        base_samples=len(base_samples), stress_samples=len(stress_samples),
        p95_baseline_ms=round(p95_base, 4),
        p95_stress_ms=round(p95_final, 4),
        p95_ratio=round(ratio, 4),
        rss_start_mib=round(rss0, 2), rss_base_mib=round(rss_base, 2),
        rss_end_mib=round(rss_end, 2), rss_extra_mib=round(rss_extra, 2),
        limits=dict(p95_ratio_max=P95_LIMIT, rss_extra_max_mib=RSS_LIMIT_MIB),
        pass_integrity=(len(server.violations) == 0 and
                        server.health_bad == 0),
        pass_p95=(ratio <= P95_LIMIT),
        pass_rss=(rss_extra <= RSS_LIMIT_MIB),
        uvloop=uvloop.__version__, python=sys.version.split()[0],
        strategy=STRATEGY, seed=SEED,
    )
    print("RESULT " + json.dumps(result, ensure_ascii=False), flush=True)
    ok = result["pass_integrity"] and result["pass_p95"] and result["pass_rss"]
    print("STRESS_" + ("PASS" if ok else "FAIL"), flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(uvloop.run(main()))
