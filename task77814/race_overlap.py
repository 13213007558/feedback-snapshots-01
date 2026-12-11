"""Correct same-batch overlap: victim fully registered+waiting before the
trigger fd (lower fd, dispatched first in the batch) cancels it while the
victim's readable event is already in the same epoll batch. The shared buffer
is immediately reused by a new receive on a separate socket and (optionally)
the victim fd is closed and a new connection reuses that fd synchronously.

TRACE77814 C traces let us detect any late RECV_ENTER after STOP_READING.
"""
import asyncio
import os
import random
import socket
import sys

import uvloop

ITERS = int(os.environ.get("ITERS", "300"))
SEED = int(os.environ.get("SEED", "11"))
MODE = os.environ.get("MODE", "sep")  # sep = separate new fd; reuse = fd reuse


def mk_listener():
    lst = socket.socket(); lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lst.bind(("127.0.0.1", 0)); lst.listen(32)
    return lst


def connect(addr):
    s = socket.socket(); s.connect(addr); return s


class Iter:
    def __init__(self, loop, rng, i):
        self.loop = loop; self.rng = rng; self.i = i
        self.lst = mk_listener(); self.addr = self.lst.getsockname()
        # Trigger connection accepted FIRST -> lower server fd.
        self.tc = connect(self.addr); self.ts, _ = self.lst.accept()
        # Victim accepted SECOND -> higher server fd (dispatched after trigger
        # in ascending-fd batch order).
        self.vc = connect(self.addr); self.vs, _ = self.lst.accept()
        # New peer for buffer reuse (and fd reuse variant).
        self.nc = connect(self.addr); self.ns, _ = self.lst.accept()
        for s in (self.ts, self.vs, self.ns, self.tc, self.vc, self.nc):
            s.setblocking(False)
        self.lst.setblocking(False)
        self.buf = bytearray(1 << 16)
        self.old_cid = 300000 + i
        self.new_cid = 400000 + i
        self.old_payload = (b"<<OLD%d>>" % self.old_cid + b"O" * 48) * \
            self.rng.randint(4, 12)
        self.new_payload = (b"<<NEW%d>>" % self.new_cid + b"N" * 48) * \
            self.rng.randint(4, 12)
        self.fired = False
        self.new_task = None
        self.new_result = None
        self.violations = []

    async def wait_registered(self, task, timeout=2.0):
        end = asyncio.get_running_loop().time() + timeout
        while asyncio.get_running_loop().time() < end:
            w = getattr(task, "_fut_waiter", None)
            if w is not None:
                return True
            await asyncio.sleep(0.001)
        return False

    def trigger_cb(self):
        if self.fired:
            return
        self.fired = True
        try:
            self.loop.remove_reader(self.ts)
        except Exception:
            pass
        vt = self.vt
        if vt is not None and not vt.done():
            vt.cancel()
        if MODE == "reuse":
            # Close victim fd so the pre-connected new server socket... note
            # self.ns is already accepted; to reuse vs fd we'd need a fresh
            # accept; instead close vs and dup ns onto vs fd is not needed for
            # the buffer-window test. Keep separate socket for MODE=sep.
            try: self.vs.close()
            except OSError: pass
        # Reuse the SAME buffer for the new connection's receive.
        self.new_task = self.loop.create_task(
            self.loop.sock_recv_into(self.ns, self.buf), name="new-recv")
        self.new_task.add_done_callback(self._new_done)

    def _new_done(self, t):
        try:
            n = t.result()
        except BaseException as exc:
            self.new_result = ("err", repr(exc)); return
        data = bytes(self.buf[:n])
        self.new_result = ("ok", n, data)
        if b"<<OLD" in data or (b"<<OLD%d>>" % self.old_cid) in data:
            self.violations.append(("old-in-new", self.i, n, data[:200]))

    async def run(self):
        loop = self.loop
        # Arm victim and wait until its future is actually installed.
        self.vt = loop.create_task(
            loop.sock_recv_into(self.vs, self.buf), name="victim")
        ok = await self.wait_registered(self.vt)
        if not ok:
            self.violations.append(("victim-not-registered", self.i,))
        # Arm trigger.
        loop.add_reader(self.ts, self.trigger_cb)
        # Queue both ready payloads for the next epoll batch.
        self.vc.sendall(self.old_payload)
        self.tc.sendall(b"T")
        self.nc.sendall(self.new_payload)
        # Wait for the overlap batch + handoff.
        for _ in range(200):
            if self.fired and self.new_result is not None:
                break
            await asyncio.sleep(0.002)
        if self.new_task is not None and not self.new_task.done():
            try:
                await asyncio.wait_for(self.new_task, timeout=2)
            except BaseException:
                pass
        try:
            await asyncio.wait_for(asyncio.shield(self.vt), timeout=2)
        except BaseException:
            pass
        await asyncio.sleep(0.02)
        try: loop.remove_reader(self.ts)
        except Exception: pass
        for s in (self.tc, self.vc, self.nc, self.ts, self.vs, self.ns,
                  self.lst):
            try: s.close()
            except OSError: pass
        return self.violations


async def main():
    rng = random.Random(SEED)
    bad = []
    fired = 0
    for i in range(ITERS):
        it = Iter(asyncio.get_running_loop(), rng, i)
        v = await it.run()
        if it.fired: fired += 1
        if v:
            bad.extend(v)
            print("VIOLATION", v[:3], flush=True)
            if len(bad) >= 5:
                break
        if i % 50 == 0:
            print(f"[iter {i}] fired={fired} bad={len(bad)}", flush=True)
    print(f"OVERLAP_DONE iters={ITERS} fired={fired} bad={len(bad)} mode={MODE}",
          flush=True)
    print("OVERLAP_" + ("FAIL" if bad else "CLEAN"), flush=True)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(uvloop.run(main()))
