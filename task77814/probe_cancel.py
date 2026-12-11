"""Trace cancellation cleanup for Loop.sock_recv_into (seed uvloop)."""
import asyncio
import sys
import socket

import uvloop


def pair():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect(("127.0.0.1", port))
    accepted, _ = server.accept()
    client.setblocking(False)
    accepted.setblocking(False)
    return server, accepted, client


async def scenario(mode):
    loop = asyncio.get_running_loop()
    server, accepted, client = pair()
    fd = client.fileno()
    trace = []
    orig_remove = loop.remove_reader

    def traced_remove(fileobj):
        trace.append(("remove", getattr(fileobj, "fileno", lambda: -1)()))
        return orig_remove(fileobj)

    loop.remove_reader = traced_remove

    buf = bytearray(b"Z" * 64)
    task = loop.create_task(loop.sock_recv_into(client, buf), name="recv")
    await asyncio.sleep(0.05)
    print(f"[{mode}] registered fd={fd}; trace={trace}", flush=True)

    if mode == "pending":
        task.cancel()
        try:
            await task
        except BaseException as exc:
            print(f"[{mode}] task -> {type(exc).__name__}: {exc}", flush=True)
    elif mode == "data_cancel":
        accepted.sendall(b"OLD-PAYLOAD-" + b"o" * 40)
        task.cancel()
        await asyncio.sleep(0.15)
        print(f"[{mode}] done={task.done()} cancelled={task.cancelled()}", flush=True)
    elif mode == "ready":
        accepted.sendall(b"HELLO-DATA")
        n = await task
        print(f"[{mode}] read n={n} data={bytes(buf[:n])!r}", flush=True)

    await asyncio.sleep(0.1)
    print(f"[{mode}] after settle trace={trace} task_done={task.done()}", flush=True)

    server2, accepted2, client2 = pair()
    fd2 = client2.fileno()
    task2 = loop.create_task(loop.sock_recv_into(client2, buf), name="recv2")
    await asyncio.sleep(0.05)
    accepted2.sendall(b"NEW-" + b"n" * 40)
    n2 = await task2
    print(f"[{mode}] newconn fd={fd2} (old fd={fd}) n={n2} "
          f"data={bytes(buf[:n2])!r}", flush=True)

    for sock in (accepted, client, accepted2, client2, server, server2):
        try:
            sock.close()
        except OSError:
            pass


async def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "pending"
    await scenario(mode)
    print("PROBE DONE", uvloop.__version__, sys.version.split()[0], flush=True)


if __name__ == "__main__":
    uvloop.run(main())
