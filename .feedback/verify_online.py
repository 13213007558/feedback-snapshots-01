"""Online verification of the blocking-alert fix.

Scenario (mirrors the production incident):
  * A gevent service with TWO hubs: the original hub in the main thread
    (hub A) and a second hub in a dedicated native thread (hub B).
  * A persistent TCP connection and a standing monitor frequency
    (max_blocking_time = 0.4s).
  * The alert frequency is temporarily raised (0.4 -> 0.05) and then
    restored *while* hub B is genuinely blocked (the episode spans the
    config change). Hub A has its own genuine, overlapping block.

Expected after the fix:
  * Each hub reports its blocking episode exactly once, and the report
    is attributable to the right hub (event.hub + 'Blocked hub:' line +
    hub thread id in the stack).
  * The alert timestamp falls inside the actual blocking window and the
    captured stack shows the blocking function.
  * Restoring the standing frequency neither drops the episode that
    spans the change nor duplicates it.
  * The monitor thread count returns to its original value.
  * CPU overhead during 5s of healthy load stays under 3% of one core.
  * The persistent connection and the original hub stay online.
"""
import os
import sys
import threading
import time

import gevent
from gevent import config as cfg

STANDING_PERIOD = 0.4   # standing alert frequency
RAISED_PERIOD = 0.05    # temporarily raised alert frequency
CPU_BUDGET = 0.15       # 3% of one core over the 5s health load

cfg.monitor_thread = True
cfg.max_blocking_time = STANDING_PERIOD

from gevent.events import subscribers, EventLoopBlocked
from gevent.server import StreamServer

failures = []
def check(name, cond, detail=''):
    print('%s %s %s' % ('ok  ' if cond else 'FAIL', name, detail))
    if not cond:
        failures.append(name)

# ---- collect blocking events ---------------------------------------------
events = []  # (monotonic timestamp, event)
def _on_event(event):
    if isinstance(event, EventLoopBlocked):
        events.append((time.perf_counter(), event))
subscribers.append(_on_event)

def os_thread_count():
    with open('/proc/self/status') as f:
        for line in f:
            if line.startswith('Threads:'):
                return int(line.split()[1])
    raise AssertionError('Threads: not found in /proc/self/status')

# ---- persistent echo connection on the original hub ----------------------
def _echo(sock, _addr):
    f = sock.makefile('rwb')
    while True:
        line = f.readline()
        if not line:
            return
        f.write(line)
        f.flush()

server = StreamServer(('127.0.0.1', 0), _echo)
server.start()
client = gevent.socket.create_connection(('127.0.0.1', server.server_port))
client_file = client.makefile('rwb')

def ping():
    client.sendall(b'ping\n')
    return client_file.readline() == b'ping\n'

check('persistent connection established', ping())

# ---- second hub in its own native thread ---------------------------------
hub_a = gevent.get_hub()
box = {}
sec_ready = threading.Event()
sec_stop = threading.Event()

def secondary_main():
    box['hub_b'] = gevent.get_hub()  # hub B lives in this thread
    sec_ready.set()
    while not sec_stop.is_set():
        gevent.sleep(0.2)

sec = threading.Thread(target=secondary_main, name='secondary-hub')
sec.start()
sec_ready.wait(5)
hub_b = box['hub_b']

# wait for both monitor threads to come online
deadline = time.perf_counter() + 5
while time.perf_counter() < deadline:
    if (hub_a.periodic_monitoring_thread is not None
            and hub_b.periodic_monitoring_thread is not None):
        break
    gevent.sleep(0.05)
monitor_a = hub_a.periodic_monitoring_thread
monitor_b = hub_b.periodic_monitoring_thread
check('both hubs have monitor threads', monitor_a and monitor_b)
baseline_threads = os_thread_count()

# ---- blockers -------------------------------------------------------------
def blocker_b(duration, sink):
    sink['b_start'] = time.perf_counter()
    end = time.perf_counter() + duration
    while time.perf_counter() < end:
        pass
    sink['b_end'] = time.perf_counter()

def blocker_a(duration, sink):
    sink['a_start'] = time.perf_counter()
    end = time.perf_counter() + duration
    while time.perf_counter() < end:
        pass
    sink['a_end'] = time.perf_counter()

# ---- timeline: raise frequency, overlapping blocks, restore mid-block ----
cfg.max_blocking_time = RAISED_PERIOD
gevent.sleep(0.7)  # let both monitors adopt the raised frequency

hub_b.loop.run_callback(lambda: gevent.spawn(blocker_b, 1.2, box))
gevent.sleep(0.4)                       # B is blocking; A still healthy
cfg.max_blocking_time = STANDING_PERIOD # restore standing frequency mid-block
gevent.spawn(blocker_a, 0.6, box)       # A blocks [+0.4, +1.0], overlapping B
gevent.sleep(2.0)                       # returns after A's block finishes
gevent.sleep(0.5)                       # settle: any duplicates would arrive now

# ---- assertions -----------------------------------------------------------
ev_a = [e for e in events if e[1].hub is hub_a]
ev_b = [e for e in events if e[1].hub is hub_b]
check('hub A reported its episode exactly once', len(ev_a) == 1,
      'got %d' % len(ev_a))
check('hub B reported its episode exactly once', len(ev_b) == 1,
      'got %d' % len(ev_b))
check('no unattributed events', len(events) == len(ev_a) + len(ev_b))

if ev_a:
    t, ev = ev_a[0]
    text = '\n'.join(ev.info)
    check('A: alert time inside block window',
          box['a_start'] - 0.1 <= t <= box['a_end'] + 0.2,
          't=%.2f window=[%.2f, %.2f]' % (t, box['a_start'], box['a_end']))
    hub_line = [l for l in ev.info if l.startswith('    Blocked hub:')]
    check('A: report names the blocked hub',
          bool(hub_line) and hex(id(hub_a)) in hub_line[0], hub_line[0].strip() if hub_line else 'missing')
    check('A: report has hub thread id', hex(hub_a.thread_ident) in text)
    check('A: stack aligned with blocking code', 'blocker_a' in text)
if ev_b:
    t, ev = ev_b[0]
    text = '\n'.join(ev.info)
    check('B: alert time inside block window',
          box['b_start'] - 0.1 <= t <= box['b_end'] + 0.2,
          't=%.2f window=[%.2f, %.2f]' % (t, box['b_start'], box['b_end']))
    hub_line = [l for l in ev.info if l.startswith('    Blocked hub:')]
    check('B: report names the blocked hub',
          bool(hub_line) and hex(id(hub_b)) in hub_line[0], hub_line[0].strip() if hub_line else 'missing')
    check('B: report has hub thread id', hex(hub_b.thread_ident) in text)
    check('B: stack aligned with blocking code', 'blocker_b' in text)

check('monitor thread count back to original',
      os_thread_count() == baseline_threads,
      'baseline=%d now=%d' % (baseline_threads, os_thread_count()))
check('same monitor objects after restore',
      hub_a.periodic_monitoring_thread is monitor_a
      and hub_b.periodic_monitoring_thread is monitor_b)
check('monitors still running', monitor_a.should_run and monitor_b.should_run)

# ---- 5s of healthy load: CPU overhead ------------------------------------
events_before = len(events)
times_before = os.times()
load_end = time.perf_counter() + 5.0
roundtrips = 0
while time.perf_counter() < load_end:
    if ping():
        roundtrips += 1
    gevent.sleep(0.02)
times_after = os.times()
cpu_used = ((times_after.user - times_before.user)
            + (times_after.system - times_before.system))
check('health load kept working', roundtrips > 100, '%d roundtrips' % roundtrips)
check('CPU delta <= 3%% of one core over 5s', cpu_used <= CPU_BUDGET,
      'used %.3fs of %.2fs budget' % (cpu_used, CPU_BUDGET))
check('no alerts during healthy load', len(events) == events_before)

# ---- service still online -------------------------------------------------
check('persistent connection still online', ping())
check('original hub intact and current', gevent.get_hub() is hub_a)
box.clear()
hub_b.loop.run_callback(lambda: box.setdefault('b_alive', gevent.get_hub() is hub_b))
gevent.sleep(0.3)
check('second hub still online', box.get('b_alive'))

sec_stop.set()
sec.join(timeout=5)
server.stop()

print()
if failures:
    print('FAILED: %d check(s): %s' % (len(failures), ', '.join(failures)))
    sys.exit(1)
print('ALL CHECKS PASSED')
