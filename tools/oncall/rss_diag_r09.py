"""Diagnostic: where does RSS remain after a large retire/reclaim wave?"""
import ctypes, gc, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import acceptance_r09 as acc
from prometheus_client import CollectorRegistry, Counter

N = int(sys.argv[1]) if len(sys.argv) > 1 else 100000
rss = acc.current_rss_bytes
reg = CollectorRegistry()
m = Counter('diag_events_total', 'diag', ['device'], registry=reg)
for i in range(32):
    m.labels(device='base-%02d' % i).inc(100)
acc.release_heap(); time.sleep(0.2)
base = rss()
print('base MiB %.2f' % (base/acc.MIB))
t0 = time.monotonic()
for i in range(N):
    c = m.labels(device='churn-%d' % i)
    c.inc(1)
    m.retire('churn-%d' % i, grace=0.75)
print('churn done %.2fs rss %.2f MiB retired=%d metrics=%d' % (
    time.monotonic()-t0, rss()/acc.MIB, len(m._retired), len(m._metrics)))
# wait for autonomous reaper drain
deadline = time.monotonic()+5
while m._retired and time.monotonic() < deadline:
    time.sleep(0.05)
print('after reaper drain: retired=%d metrics=%d rss %.2f MiB' % (
    len(m._retired), len(m._metrics), rss()/acc.MIB))
print('  getsizeof _metrics table: %.2f MiB; _retired table: %.2f MiB' % (
    sys.getsizeof(m._metrics)/acc.MIB, sys.getsizeof(m._retired)/acc.MIB))
gc.collect()
print('after gc.collect: rss %.2f MiB; gc objects tracked=%d' % (rss()/acc.MIB, len(gc.get_objects())))
libc = ctypes.CDLL('libc.so.6', use_errno=True)
for k in range(3):
    libc.malloc_trim(0)
    time.sleep(0.1)
    print('after malloc_trim#%d: rss %.2f MiB delta %.2f' % (k+1, rss()/acc.MIB, (rss()-base)/acc.MIB))
# replace empty dicts with fresh ones and trim again
m._metrics = {}
m._retired = {}
gc.collect()
libc.malloc_trim(0)
print('after dict reset + trim: rss %.2f MiB delta %.2f' % (rss()/acc.MIB, (rss()-base)/acc.MIB))
# count live child-ish objects
children = [o for o in gc.get_objects() if type(o).__name__ == 'Counter']
print('live Counter objects:', len(children))
