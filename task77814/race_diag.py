import asyncio, os, socket, sys, traceback
import uvloop

def listen_pair():
    lst = socket.socket(); lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lst.bind(("127.0.0.1", 0)); lst.listen(16); return lst

async def main():
    loop = asyncio.get_running_loop()
    lst = listen_pair()
    addr = lst.getsockname()
    vc = socket.socket(); vc.connect(addr)
    tc = socket.socket(); tc.connect(addr)
    nc = socket.socket(); nc.connect(addr)
    vs, _ = lst.accept(); ts, _ = lst.accept(); ns, _ = lst.accept()
    for s in (vs, ts, ns, vc, tc, nc): s.setblocking(False)
    lst.setblocking(False)
    print(f"FDS listener={lst.fileno()} vc={vc.fileno()} tc={tc.fileno()} nc={nc.fileno()} "
          f"vs={vs.fileno()} ts={ts.fileno()} ns={ns.fileno()}", flush=True)

    old = b"OLDMARK-" + b"O"*100
    new = (b"NEWMARK-" + b"N"*64) * 10
    vc.sendall(old); tc.sendall(b"T"); nc.sendall(new)
    print(f"payloads old={len(old)} new={len(new)}", flush=True)

    buf = bytearray(1 << 16)
    orig_remove = loop.remove_reader
    def traced_remove(f):
        print(f"PY_REMOVE fd={f.fileno() if hasattr(f,'fileno') else f}", flush=True)
        traceback.print_stack(limit=6)
        return orig_remove(f)
    loop.remove_reader = traced_remove

    state = {"fired": False, "new_task": None}
    def trigger_cb():
        if state["fired"]: return
        state["fired"] = True
        print("TRIGGER_CB enter", flush=True)
        try: loop.remove_reader(ts)
        except Exception as e: print("trig remove err", e, flush=True)
        vt = state["vt"]
        print(f"TRIGGER victim done={vt.done()} waiter={type(getattr(vt,'_fut_waiter',None))} "
              f"waiter_cancelled={getattr(vt._fut_waiter,'cancelled',lambda: '?')()} "
              f"must_cancel={getattr(vt,'_must_cancel','?')}", flush=True)
        vt.cancel()
        print(f"TRIGGER after cancel victim done={vt.done()} "
              f"waiter={type(getattr(vt,'_fut_waiter',None))} "
              f"waiter_cancelled={getattr(vt._fut_waiter,'cancelled',lambda: '?')()} "
              f"must_cancel={getattr(vt,'_must_cancel','?')}", flush=True)
        try: vs.close()
        except OSError: pass
        nt = loop.create_task(loop.sock_recv_into(ns, buf), name="new-recv")
        state["new_task"] = nt
        nt.add_done_callback(lambda t: print("NEW_DONE", t.result() if not t.exception() else t.exception(), flush=True))
        print("TRIGGER_CB exit", flush=True)

    loop.add_reader(ts, trigger_cb)
    vt = loop.create_task(loop.sock_recv_into(vs, buf), name="victim-recv")
    state["vt"] = vt
    await asyncio.sleep(0)
    print(f"after sleep0 victim waiter={type(vt._fut_waiter)} "
          f"waiter_cancel={vt._fut_waiter.cancelled()}", flush=True)
    for _ in range(100):
        if state["fired"] and state["new_task"] is not None and state["new_task"].done():
            break
        await asyncio.sleep(0.002)
    await asyncio.sleep(0.1)
    print(f"END victim_done={vt.done()} victim_cancelled={vt.cancelled()} "
          f"new_done={state['new_task'].done() if state['new_task'] else None}", flush=True)
    if state["new_task"] and state["new_task"].done() and not state["new_task"].cancelled():
        try:
            n = state["new_task"].result()
            print(f"NEW read n={n} prefix={bytes(buf[:24])!r} old_in_buf={b'OLDMARK' in bytes(buf[:n])}", flush=True)
        except BaseException as e:
            print("NEW exc", repr(e), flush=True)
    for t in (vt, state["new_task"]):
        if t is not None and not t.done():
            t.cancel()
    await asyncio.sleep(0.1)
    for s in (vc, tc, nc, vs, ts, ns, lst):
        try: s.close()
        except OSError: pass
    print("DIAG DONE", flush=True)

uvloop.run(main())
