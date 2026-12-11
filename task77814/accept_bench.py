"""Clean acceptance + overhead A/B harness for uid 77814.

Runs the shared-buffer-pool device-forwarding scenario with a real
cancel/read-ready overlap churn, while N long-lived health peers exchange
framed small packets. Reports integrity violations, health P95 ratio
(baseline quiet window vs churn window) and RSS delta. Designed to be run
against different uvloop .so builds with identical parameters for A/B.
"""
import array
import asyncio
import json
import os
import random
import socket
import sys
import time

import uvloop

ROUNDS = int(os.environ.get("ROUNDS", "1500"))
HEALTHY = int(os.environ.get("HEALTHY", "12"))
BUF_KB = int(os.environ.get("BUF_KB", "128"))
BASE_SECONDS = float(os.environ.get("BASE_SECONDS", "2.0"))
SEED = int(os.environ.get("SEED", "20261212"))
LABEL = os.environ.get("LABEL", "run")
P95_LIMIT = float(os.environ.get("P95_LIMIT", "1.12"))
RSS_LIMIT_MIB = float(os.environ.get("RSS_LIMIT_MIB", "16"))
HANDSHAKE_LEN = 32
MAGIC = b"DV1!"


def rss_mib():
    try:
        for line in open("/proc/self/status"):
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) / 1024.0
    except OSError:
        return -1.0


def hwm_mib():
    try:
        for line in open("/proc/self/status"):
            if line.startswith("VmHWM:"):
                return int(line.split()[1]) / 1024.0
    except OSError:
        return -1.0


def handshake(kind, cid=0):
    if kind == "H":
        return b"H" + cid.to_bytes(8, "big") + b"\x00" * (HANDSHAKE_LEN - 9)
    return b"P" + b"\x00" * (HANDSHAKE_LEN - 1)


def make_payload(cid, seq, length):
    marker = b"<<C%dS%d>>" % (cid, seq)
    unit = marker + bytes([65 + (cid % 26)]) * 16
    body = (unit * ((length // len(unit)) + 1))[:length]
    return MAGIC + cid.to_bytes(4, "big") + seq.to_bytes(4, "big") + \
        length.to_bytes(4, "big") + body


def parse_chunk(chunk, expected_cid):
    cids, bad, pos = set(), [], 0
    while True:
        i = chunk.find(b"<<C", pos)
        if i < 0:
            break
        j = chunk.find(b">>", i)
        if j < 0:
            break
        token = chunk[i:j + 2]
        try:
            cid = int(token[3:-2].split(b"S")[0])
            cids.add(cid)
            if cid != expected_cid:
                bad.append(token.decode("latin1"))
        except Exception:
            bad.append(token.decode("latin1", "replace"))
        pos = j + 2
    return sorted(cids), bad


async def recv_exact(loop, sock, n):
    chunks, remaining = [], n
    while remaining:
        b = await loop.sock_recv(sock, remaining)
        if not b:
            raise ConnectionError("eof")
        chunks.append(b)
        remaining -= len(b)
    return b"".join(chunks)


class Pool:
    def __init__(self, size):
        self.size = size
        self.free = [bytearray(size)]

    def acquire(self):
        return self.free.pop() if self.free else bytearray(self.size)

    def release(self, buf):
        if len(self.free) == 0:
            self.free.append(buf)

    def shrink_one(self):
        # Keep exactly one buffer in circulation; called while the victim
        # holds the current one, so all spares are discarded.
        self.free.clear()


class Server:
    def __init__(self):
        self.loop = asyncio.get_running_loop()
        self.pool = Pool(BUF_KB * 1024)
        self.lst = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.lst.bind(("127.0.0.1", 0))
        self.lst.listen(128)
        self.lst.setblocking(False)
        self.addr = self.lst.getsockname()
        self.victims = {}
        self.violations = []
        self.health_ok = 0
        self.health_bad = 0
        self.stop = False
        self._cid = 0

    def alloc_cid(self):
        self._cid += 1
        return 500000 + self._cid

    async def serve(self):
        while not self.stop:
            try:
                conn, _ = await self.loop.sock_accept(self.lst)
            except asyncio.CancelledError:
                raise
            except OSError:
                if self.stop:
                    return
                raise
            conn.setblocking(False)
            asyncio.create_task(self.worker(conn))

    async def worker(self, sock):
        try:
            hs = await recv_exact(self.loop, sock, HANDSHAKE_LEN)
            if hs[0:1] == b"H":
                await self.device(sock, int.from_bytes(hs[1:9], "big"))
            elif hs[0:1] == b"P":
                await self.health(sock)
        except asyncio.CancelledError:
            raise
        except Exception:
            return
        finally:
            try:
                sock.close()
            except OSError:
                pass

    async def health(self, sock):
        while not self.stop:
            hdr = await recv_exact(self.loop, sock, 3)
            ln = int.from_bytes(hdr[1:3], "big")
            msg = await recv_exact(self.loop, sock, ln)
            await self.loop.sock_sendall(
                sock, b"E" + len(msg).to_bytes(2, "big") + msg)

    async def device(self, sock, cid):
        self.victims[cid] = asyncio.current_task()
        try:
            while not self.stop:
                buf = self.pool.acquire()
                try:
                    n = await self.loop.sock_recv_into(sock, buf)
                    if n == 0:
                        return
                    cids, bad = parse_chunk(bytes(buf[:n]), cid)
                    if bad or any(c != cid for c in cids):
                        self.violations.append(dict(cid=cid, n=n, cids=cids,
                                                    bad=bad[:4]))
                        print("CONTAM " + json.dumps(self.violations[-1]),
                              flush=True)
                    ack = json.dumps(dict(cid=cid, n=n, cids=cids)).encode()
                    await self.loop.sock_sendall(
                        sock, b"A" + len(ack).to_bytes(4, "big") + ack)
                finally:
                    self.pool.release(buf)
        finally:
            self.victims.pop(cid, None)


async def health_peer(server, idx, stop_evt, rtt_base, rtt_stress,
                      churn_start):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect(server.addr)
    sock.setblocking(False)
    loop = asyncio.get_running_loop()
    await loop.sock_sendall(sock, handshake("P"))
    seq = 0
    while not stop_evt.is_set():
        msg = b"PING-%03d-%06d-" % (idx, seq) + b"x" * 24
        frame = b"P" + len(msg).to_bytes(2, "big") + msg
        t0 = time.perf_counter()
        await loop.sock_sendall(sock, frame)
        hdr = await recv_exact(loop, sock, 3)
        ln = int.from_bytes(hdr[1:3], "big")
        echo = await recv_exact(loop, sock, ln)
        dt = (time.perf_counter() - t0) * 1000.0
        now = time.monotonic()
        if now < churn_start:
            rtt_base.append(dt)
        else:
            rtt_stress.append(dt)
        if echo != msg:
            server.health_bad += 1
        else:
            server.health_ok += 1
        seq += 1
    try:
        sock.close()
    except OSError:
        pass


async def open_device(loop, server, cid, payload):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(server.addr)
    s.setblocking(False)
    await loop.sock_sendall(s, handshake("H", cid))
    await loop.sock_sendall(s, payload)
    return s


async def read_ack(loop, s):
    hdr = await recv_exact(loop, s, 5)
    ln = int.from_bytes(hdr[1:5], "big")
    return json.loads(await recv_exact(loop, s, ln))


def pct(arr, p):
    if not arr:
        return 0.0
    v = sorted(arr)
    k = (len(v) - 1) * p / 100.0
    f = int(k)
    c = min(f + 1, len(v) - 1)
    return v[f] + (v[c] - v[f]) * (k - f)


async def main():
    rng = random.Random(SEED)
    server = Server()
    serve_task = asyncio.create_task(server.serve())
    rss0, hwm0 = rss_mib(), hwm_mib()
    await asyncio.sleep(0.3)

    stop_evt = asyncio.Event()
    rtt_base = array.array("d")
    rtt_stress = array.array("d")
    churn_start = time.monotonic() + BASE_SECONDS
    peers = [asyncio.create_task(health_peer(
        server, i, stop_evt, rtt_base, rtt_stress, churn_start))
        for i in range(HEALTHY)]

    # Quiet baseline window.
    await asyncio.sleep(BASE_SECONDS)
    p95_base = pct(rtt_base, 95)
    rss_base = rss_mib()
    print(f"[baseline] samples={len(rtt_base)} p95={p95_base:.4f} "
          f"rss={rss_base:.2f}", flush=True)

    t0 = time.perf_counter()
    for r in range(ROUNDS):
        loop = asyncio.get_running_loop()
        cid_old = 600000 + r * 2
        cid_new = cid_old + 1
        lo = BUF_KB * 1024 - rng.randint(0, 4096) - 16
        ln = BUF_KB * 1024 - rng.randint(0, 4096) - 16
        old_p = make_payload(cid_old, 0, lo)
        new_p = make_payload(cid_new, 0, ln)

        old_s = await open_device(loop, server, cid_old, old_p)
        for _ in range(200):
            if cid_old in server.victims:
                break
            await asyncio.sleep(0.001)
        victim = server.victims.get(cid_old)

        # Shrink to the single circulating buffer while the victim holds it.
        server.pool.shrink_one()

        mode = r % 3
        if mode == 0:
            await asyncio.sleep(rng.uniform(0.0, 0.004))
            if victim is not None:
                victim.cancel()
        elif mode == 1 and victim is not None:
            loop.call_soon(victim.cancel)
            await asyncio.sleep(0)
        else:
            await asyncio.sleep(0)
            if victim is not None:
                victim.cancel()

        if victim is not None:
            try:
                await asyncio.wait_for(asyncio.shield(victim), timeout=2)
            except BaseException:
                pass
        await asyncio.sleep(rng.uniform(0.0, 0.002))
        try:
            old_s.close()
        except OSError:
            pass

        new_s = await open_device(loop, server, cid_new, new_p)
        try:
            ack = await asyncio.wait_for(read_ack(loop, new_s), timeout=5)
            if any(c != cid_new for c in ack.get("cids", [])) or ack.get("bad"):
                server.violations.append(dict(role="new-ack", round=r, **ack))
        except BaseException as exc:
            server.violations.append(dict(role="ack-error", round=r,
                                           error=repr(exc)))
        try:
            new_s.close()
        except OSError:
            pass
        if len(server.violations) >= 10:
            break

    elapsed = time.perf_counter() - t0
    stop_evt.set()
    for p in peers:
        try:
            await asyncio.wait_for(p, timeout=5)
        except BaseException:
            pass
    await asyncio.sleep(0.2)
    rss_end, hwm_end = rss_mib(), hwm_mib()

    server.stop = True
    serve_task.cancel()
    await asyncio.sleep(0.2)

    p95_stress = pct(rtt_stress, 95)
    ratio = p95_stress / p95_base if p95_base > 0 else 1.0
    rss_extra = max(0.0, rss_end - max(rss0, rss_base))
    result = dict(label=LABEL, rounds=ROUNDS, elapsed_s=round(elapsed, 2),
                  violations=len(server.violations),
                  samples=server.violations[:5],
                  health_ok=server.health_ok, health_bad=server.health_bad,
                  base_n=len(rtt_base), stress_n=len(rtt_stress),
                  p95_base_ms=round(p95_base, 4),
                  p95_stress_ms=round(p95_stress, 4),
                  p95_ratio=round(ratio, 4),
                  rss_start=round(rss0, 2), rss_base=round(rss_base, 2),
                  rss_end=round(rss_end, 2), rss_hwm_end=round(hwm_end, 2),
                  rss_extra_mib=round(rss_extra, 2),
                  limits=dict(p95_ratio_max=P95_LIMIT,
                              rss_extra_max_mib=RSS_LIMIT_MIB),
                  pass_integrity=(not server.violations and
                                  server.health_bad == 0),
                  pass_p95=ratio <= P95_LIMIT,
                  pass_rss=rss_extra <= RSS_LIMIT_MIB,
                  uvloop=uvloop.__version__, python=sys.version.split()[0])
    print("ACCEPT " + json.dumps(result, ensure_ascii=False), flush=True)
    ok = result["pass_integrity"] and result["pass_p95"] and result["pass_rss"]
    print("ACCEPT_" + ("PASS" if ok else "FAIL"), flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(uvloop.run(main()))
