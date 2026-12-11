"""Outer-receiver + shared-buffer cancellation propagation probe."""
import asyncio
import sys
import socket

import uvloop


def pair():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0)); server.listen(1)
    port = server.getsockname()[1]
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect(("127.0.0.1", port))
    accepted, _ = server.accept()
    client.setblocking(False); accepted.setblocking(False)
    return server, accepted, client


class Pool:
    def __init__(self, size=1):
        self.bufs = [bytearray(1 << 16) for _ in range(size)]
        self.held = []
    def acquire(self):
        b = self.bufs.pop() if self.bufs else bytearray(1 << 16)
        self.held.append(b); return b
    def release(self, b):
        if b in self.held: self.held.remove(b)
        self.bufs.append(b)


async def receiver(sock, pool, got, cancel_after=None):
    buf = pool.acquire()
    try:
        n = await asyncio.get_running_loop().sock_recv_into(sock, buf)
        got["n"] = n
        got["data"] = bytes(buf[:n])
        return n
    except asyncio.CancelledError:
        got["cancelled"] = True
        raise
    finally:
        pool.release(buf)
        got["released"] = True


async def scenario(mode):
    loop = asyncio.get_running_loop()
    server, accepted, client = pair()
    fd = client.fileno()
    pool = Pool(1)
    got = {}
    trace = []
    orig_remove = loop.remove_reader
    def traced(fileobj):
        trace.append(("remove", fileobj.fileno()))
        return orig_remove(fileobj)
    loop.remove_reader = traced

    task = loop.create_task(receiver(client, pool, got), name="outer-recv")
    await asyncio.sleep(0.08)
    print(f"[{mode}] outer registered fd={fd} trace={trace} "
          f"pool_free={len(pool.bufs)} held={len(pool.held)}", flush=True)

    if mode == "pending":
        task.cancel()
    elif mode == "data_cancel":
        accepted.sendall(b"OLD-" + b"o" * 100)
        task.cancel()
    elif mode == "cancel_from_cb":
        # sibling control connection whose ready callback cancels the victim
        s2, a2, c2 = pair()
        async def control():
            await loop.sock_recv(a2, 1)  # a2 is server-side accepted sock... use c2?
        # simpler: schedule cancellation via call_soon after send ordering
        accepted.sendall(b"OLD-" + b"o" * 100)
        loop.call_soon(task.cancel)
    try:
        await asyncio.wait_for(task, timeout=2)
        print(f"[{mode}] outer returned {got.get('n')}", flush=True)
    except BaseException as exc:
        print(f"[{mode}] outer -> {type(exc).__name__}", flush=True)
    await asyncio.sleep(0.15)
    print(f"[{mode}] settled got={got} trace={trace} "
          f"pool_free={len(pool.bufs)} held={len(pool.held)}", flush=True)

    # New connection reusing the released buffer.
    server3, accepted3, client3 = pair()
    fd3 = client3.fileno()
    got2 = {}
    t2 = loop.create_task(receiver(client3, pool, got2))
    await asyncio.sleep(0.08)
    accepted3.sendall(b"NEW-" + b"n" * 100)
    await asyncio.wait_for(t2, timeout=2)
    print(f"[{mode}] newconn fd={fd3} oldfd={fd} got2={got2.get('n')} "
          f"data_prefix={got2.get('data', b'')[:12]!r} has_old={b'OLD' in got2.get('data', b'')}",
          flush=True)
    for s in (accepted, client, accepted3, client3, server, server3):
        try: s.close()
        except OSError: pass


async def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "pending"
    await scenario(mode)
    print("PROBE2 DONE", flush=True)


if __name__ == "__main__":
    uvloop.run(main())
