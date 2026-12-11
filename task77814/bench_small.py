import array, asyncio, json, os, socket, sys, time
import uvloop

N = int(os.environ.get("N", "24000"))
CLIENTS = int(os.environ.get("CLIENTS", "16"))
PKT = int(os.environ.get("PKT", "64"))
LABEL = os.environ.get("LABEL", "?")

async def recv_exact(loop, s, n):
    out = b""
    while len(out) < n:
        b = await loop.sock_recv(s, n - len(out))
        if not b:
            raise ConnectionError
        out += b
    return out

async def main():
    loop = asyncio.get_running_loop()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0)); srv.listen(64); srv.setblocking(False)
    addr = srv.getsockname()

    async def handle(c):
        c.setblocking(False)
        buf = bytearray(PKT)
        try:
            while True:
                n = await loop.sock_recv_into(c, buf)
                if n == 0:
                    return
                await loop.sock_sendall(c, bytes(buf[:n]))
        except (OSError, ConnectionError):
            pass
        finally:
            c.close()

    async def serve():
        while True:
            c, _ = await loop.sock_accept(srv)
            asyncio.create_task(handle(c))
    st = asyncio.create_task(serve())
    await asyncio.sleep(0.1)

    stats = array.array("d")
    per = N // CLIENTS
    async def client(idx):
        c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        c.connect(addr); c.setblocking(False)
        msg = bytes([65 + (idx % 26)]) * PKT
        for _ in range(per):
            t0 = time.perf_counter()
            await loop.sock_sendall(c, msg)
            echo = await recv_exact(loop, c, PKT)
            stats.append((time.perf_counter() - t0) * 1000.0)
            assert echo == msg
        c.close()

    t0 = time.perf_counter()
    await asyncio.gather(*[client(i) for i in range(CLIENTS)])
    wall = time.perf_counter() - t0
    st.cancel()
    srv.close()
    v = sorted(stats)
    def pct(p):
        k = (len(v) - 1) * p / 100.0; f = int(k); c = min(f + 1, len(v) - 1)
        return v[f] + (v[c] - v[f]) * (k - f)
    print("SMALL " + json.dumps(dict(label=LABEL, n=len(v), pkt=PKT,
          p50=round(pct(50), 4), p95=round(pct(95), 4),
          p99=round(pct(99), 4), wall_s=round(wall, 3),
          uvloop=uvloop.__version__)), flush=True)

uvloop.run(main())
