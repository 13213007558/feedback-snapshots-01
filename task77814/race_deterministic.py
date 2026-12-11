"""Deterministic same-epoll-batch cancellation / buffer-reuse race probe.

A trigger connection's poll callback cancels the victim's sock_recv_into
task *while the victim's readable event is already in the same epoll batch*,
then closes the victim fd and immediately starts a new sock_recv_into on the
same pooled buffer (and a pre-connected new peer with data queued).

Runs many iterations with randomized fd ordering / payload sizes and reports
any foreign-marker bytes observed by the new connection.
"""
import asyncio
import os
import random
import socket
import sys

import uvloop

ITERS = int(os.environ.get("ITERS", "2000"))
SEED = int(os.environ.get("SEED", "1"))
OLD_MARK = b"OLDMARK-%06d-"
NEW_MARK = b"NEWMARK-%06d-"


def listen_pair():
    lst = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lst.bind(("127.0.0.1", 0))
    lst.listen(16)
    return lst


def connect_peer(addr):
    c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    c.connect(addr)
    return c


class Race:
    def __init__(self, loop, rng, it):
        self.loop = loop
        self.rng = rng
        self.it = it
        self.lst = listen_pair()
        self.addr = self.lst.getsockname()
        self.buf = bytearray(1 << 16)
        self.events = []
        self.violations = []
        self.victim_task = None
        self.vs = None
        self.ts = None
        self.ns = None
        self.nc = None
        self.trigger_armed = False
        self.trigger_fired = False
        self.handoff = False
        self.new_result = None
        self.old_cid = 1000 + it
        self.new_cid = 9000 + it

    def setup(self):
        # Peers (client side).
        self.vc = connect_peer(self.addr)
        self.tc = connect_peer(self.addr)
        self.nc = connect_peer(self.addr)
        # Accept all three server sides while the listen socket is blocking;
        # connections are already queued on loopback.
        self.vs, _ = self.lst.accept()
        self.ts, _ = self.lst.accept()
        self.ns, _ = self.lst.accept()
        for s in (self.vs, self.ts, self.ns, self.vc, self.tc, self.nc):
            s.setblocking(False)
        self.lst.setblocking(False)
        # Distinctive payloads; old is small with a unique marker, new is
        # a larger patterned blob with the new marker repeated.
        self.old_payload = OLD_MARK % self.old_cid + b"O" * self.rng.randint(1, 200)
        self.new_payload = (NEW_MARK % self.new_cid + b"N" * 64) * \
            self.rng.randint(2, 20)
        # Queue data on victim and trigger and new peer before arming.
        self.vc.sendall(self.old_payload)
        self.tc.sendall(b"T")
        self.nc.sendall(self.new_payload)

    def trigger_cb(self):
        # One-shot: runs inside libuv dispatch for the trigger fd, same batch
        # as the victim's already-fetched readable event.
        if self.trigger_fired:
            return
        self.trigger_fired = True
        try:
            self.loop.remove_reader(self.ts)
        except Exception:
            pass
        self.events.append(("trigger", self.loop.time()))
        vt = self.victim_task
        if vt is not None and not vt.done():
            vt.cancel()
        # Tear the victim socket down synchronously (io-ref delayed close may
        # close the fd inside remove_reader).
        try:
            self.vs.close()
        except OSError:
            pass
        # Hand the SAME buffer to the new connection's recv.
        self.handoff = True
        self.new_task = self.loop.create_task(
            self.loop.sock_recv_into(self.ns, self.buf), name="new-recv")
        self.new_task.add_done_callback(self._new_done)

    def _new_done(self, t):
        try:
            n = t.result()
        except BaseException as exc:
            self.new_result = ("err", repr(exc))
            return
        data = bytes(self.buf[:n])
        self.new_result = ("ok", n, data)
        if b"OLDMARK" in data or (OLD_MARK % self.old_cid in data):
            self.violations.append(("old-in-new", self.it, n,
                                     data[:128]))
        # Marker ownership check.
        if (NEW_MARK % self.new_cid) not in data and n > 0:
            self.violations.append(("no-new-mark", self.it, n, data[:64]))

    async def run(self):
        self.setup()
        loop = self.loop
        # Arm the trigger reader (synchronous UVPoll registration).
        loop.add_reader(self.ts, self.trigger_cb)
        # Arm the victim via the anchored coroutine API.
        self.victim_task = loop.create_task(
            loop.sock_recv_into(self.vs, self.buf), name="victim-recv")
        # Let the victim task register its reader, then let the next epoll
        # batch dispatch both ready fds; wait only until the trigger handoff.
        await asyncio.sleep(0)
        for _ in range(100):
            if self.handoff:
                break
            await asyncio.sleep(0.001)
        # Wait for the new receive to settle.
        if hasattr(self, "new_task"):
            try:
                await asyncio.wait_for(self.new_task, timeout=2)
            except BaseException:
                pass
        for _ in range(20):
            if self.new_result is not None:
                break
            await asyncio.sleep(0.001)
        # Cleanup.
        try:
            loop.remove_reader(self.ts)
        except Exception:
            pass
        for s in (self.vc, self.tc, self.nc, self.vs, self.ts, self.ns,
                  self.lst):
            try:
                s.close()
            except OSError:
                pass
        # Ensure victim task exception retrieved.
        if self.victim_task is not None:
            try:
                await self.victim_task
            except BaseException:
                pass
        return self.violations, self.new_result, self.events


async def main():
    rng = random.Random(SEED)
    total_v = []
    handoffs = 0
    for it in range(ITERS):
        race = Race(asyncio.get_running_loop(), rng, it)
        violations, result, events = await race.run()
        if race.handoff:
            handoffs += 1
        if violations:
            total_v.extend(violations)
            if len(total_v) >= 5:
                break
        if it % 500 == 0:
            print(f"[iter {it}] handoffs={handoffs} violations={len(total_v)}",
                  flush=True)
    print(f"RACE_DONE iters={ITERS} handoffs={handoffs} "
          f"violations={len(total_v)}", flush=True)
    for v in total_v[:5]:
        print("VIOLATION", v, flush=True)
    print("RACE_" + ("FAIL" if total_v else "CLEAN"), flush=True)
    return 1 if total_v else 0


if __name__ == "__main__":
    sys.exit(uvloop.run(main()))
