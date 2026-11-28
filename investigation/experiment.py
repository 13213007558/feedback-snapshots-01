"""
Reproducible two-shard DiskCache orphan experiment.

Scenario: a batch FanoutCache job finished; .val files remain on disk but every
business GET returns the default (empty). This script reproduces the on-disk
state, then proves what a READ-ONLY Cache.check() can establish and what an
ENABLED check(fix=True) changes.

All writes are confined to a fresh unique directory under $TMPDIR.
Nothing in this script touches any pre-existing path.
"""
import os
import sqlite3
import tempfile

from diskcache import FanoutCache
from diskcache.core import DBNAME

ROOT = tempfile.mkdtemp(prefix='diskcache-orphan-exp-', dir=os.environ['TMPDIR'])
CACHE_DIR = os.path.join(ROOT, 'job-cache')

# Payloads exceed the default disk_min_file_size of 2**15 (32 KiB, core.py:59),
# so each value spills out of SQLite into a separate .val file (core.py:202-208).
PAYLOAD = {
    'gamma': b'PAYLOAD-gamma-shard000-' + b'0' * 40000,
    'alpha': b'PAYLOAD-alpha-shard001-' + b'1' * 40000,
    'beta':  b'PAYLOAD-beta-shard001--' + b'2' * 40000,
}

def banner(t):
    print('\n' + '=' * 72 + '\n' + t + '\n' + '=' * 72)

def list_val_files(base):
    out = []
    for dp, _, fs in os.walk(base):
        for f in fs:
            if f.endswith('.val'):
                out.append(os.path.relpath(os.path.join(dp, f), base))
    return sorted(out)

def db_rows(shard_dir):
    con = sqlite3.connect(os.path.join(shard_dir, DBNAME))
    rows = con.execute(
        'SELECT rowid, key, size, filename FROM Cache ORDER BY rowid'
    ).fetchall()
    con.close()
    return rows

# ---------------------------------------------------------------------------
banner('STEP 1  Create a healthy 2-shard FanoutCache and write 3 large values')
fc = FanoutCache(CACHE_DIR, shards=2, size_limit=int(1e9))
for k, v in PAYLOAD.items():
    assert fc.set(k, v), k
for k in PAYLOAD:
    got = fc.get(k)
    print('healthy get(%-5r) -> %s' % (k, 'HIT len=%d' % len(got) if got else 'EMPTY'))

# Capture which physical .val file backs each key, per shard DB.
mapping = {}
for shard in ('000', '001'):
    sd = os.path.join(CACHE_DIR, shard)
    for rowid, key, size, fn in db_rows(sd):
        norm_key = key.decode() if isinstance(key, bytes) else key
        mapping[norm_key] = (shard, rowid, fn, size)
fc.close()
for k, v in sorted(mapping.items()):
    print('  key=%-5r shard=%s rowid=%d file=%s size=%d' % (k, *v))

# ---------------------------------------------------------------------------
banner('STEP 2  Simulate post-jam state: DB rows removed, .val files left behind')
# A crash / partial delete removed Cache rows (the authoritative index) while the
# value files were never unlinked. Reproduce by deleting rows directly.
for shard in ('000', '001'):
    con = sqlite3.connect(os.path.join(CACHE_DIR, shard, DBNAME))
    con.execute('DELETE FROM Cache')
    con.commit()
    con.close()
print('All Cache rows deleted from both shards; .val files still on disk:')
for f in list_val_files(CACHE_DIR):
    print('   ', f)

# ---------------------------------------------------------------------------
banner('STEP 3  Business GET now returns empty although files persist')
fc = FanoutCache(CACHE_DIR, shards=2, size_limit=int(1e9))
for k in PAYLOAD:
    print('  get(%-5r) -> %r' % (k, fc.get(k, default='<EMPTY>')))
fc.close()

# ---------------------------------------------------------------------------
banner('STEP 4  Place a FOREIGN (non-cache) file in shard001 + an external root file')
# These model files belonging to some other purpose that happen to live under or
# next to the cache directory. check() must not assume they are cache garbage.
foreign_in_shard = os.path.join(CACHE_DIR, '001', 'audit-notes.txt')
with open(foreign_in_shard, 'w') as fh:
    fh.write('human-placed audit note; NOT a diskcache value file\n')
foreign_at_root = os.path.join(ROOT, 'sister-app.state')
with open(foreign_at_root, 'w') as fh:
    fh.write('another application lives in this parent directory\n')
print('foreign in shard001 :', os.path.relpath(foreign_in_shard, ROOT))
print('foreign at root    :', os.path.relpath(foreign_at_root, ROOT))

# ---------------------------------------------------------------------------
banner('STEP 5  READ-ONLY check(fix=False): facts it can prove, nothing mutated')
before = sorted(list_val_files(CACHE_DIR))
fc = FanoutCache(CACHE_DIR, shards=2, size_limit=int(1e9))
warns = fc.check(fix=False)
for w in warns:
    print('  [%s] %s' % (type(w.message).__name__, w.message))
fc.close()
after = sorted(list_val_files(CACHE_DIR))
print('files identical before/after read-only check?', before == after)
print('foreign files still present?',
      os.path.exists(foreign_in_shard), os.path.exists(foreign_at_root))

# Re-open to confirm GET behaviour is unchanged by a read-only check.
fc = FanoutCache(CACHE_DIR, shards=2, size_limit=int(1e9))
print('after read-only check, get(gamma) ->', repr(fc.get('gamma', default='<EMPTY>')))
fc.close()

# Independent re-derivation of the same verdict using the SAME logic check() uses:
#   referenced files = SELECT filename FROM Cache (core.py:1930-1939)
#   on-disk files    = os.walk over the shard dir   (core.py:1965-1967)
#   unknown = on_disk - referenced, excluding cache.db (core.py:1970-1974)
banner('STEP 5b  Independent re-derivation mirroring check() line-by-line')
for shard in ('000', '001'):
    sd = os.path.join(CACHE_DIR, shard)
    con = sqlite3.connect(os.path.join(sd, DBNAME))
    integrity = con.execute('PRAGMA integrity_check').fetchone()[0]
    referenced = {
        os.path.join(sd, row[0])
        for row in con.execute(
            'SELECT filename FROM Cache WHERE filename IS NOT NULL'
        ).fetchall()
    }
    con.close()
    on_disk = set()
    for dp, _, fs in os.walk(sd):
        for f in fs:
            on_disk.add(os.path.join(dp, f))
    unknown = {p for p in (on_disk - referenced) if DBNAME not in p}
    print('  shard %s integrity_check=%r rows_referencing_files=%d'
          % (shard, integrity, len(referenced)))
    for p in sorted(unknown):
        print('      UNKNOWN (orphan / foreign):', os.path.relpath(p, ROOT))

# ---------------------------------------------------------------------------
banner('STEP 6  ENABLED check(fix=True): what it actually changes')
print('files BEFORE fix:')
for f in list_val_files(CACHE_DIR):
    print('   ', f)
fc = FanoutCache(CACHE_DIR, shards=2, size_limit=int(1e9))
warns = fc.check(fix=True)
for w in warns:
    print('  [%s] %s' % (type(w.message).__name__, w.message))
fc.close()
print('files AFTER fix:')
val_after = list_val_files(CACHE_DIR)
print('   ', val_after if val_after else '(no .val files remain)')
print('foreign audit-notes.txt still present?', os.path.exists(foreign_in_shard))
print('foreign sister-app.state untouched?  ', os.path.exists(foreign_at_root))

# ---------------------------------------------------------------------------
banner('STEP 7  Post-fix GET and final tree')
fc = FanoutCache(CACHE_DIR, shards=2, size_limit=int(1e9))
for k in PAYLOAD:
    print('  get(%-5r) -> %r' % (k, fc.get(k, default='<EMPTY>')))
fc.close()
print('\nROOT =', ROOT)
for dp, dirs, fs in os.walk(ROOT):
    for f in sorted(fs):
        print('  ', os.path.relpath(os.path.join(dp, f), ROOT))
print('\nEXPERIMENT_ROOT=%s' % ROOT)
