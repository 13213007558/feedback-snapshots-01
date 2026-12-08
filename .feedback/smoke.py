from diskcache import Cache, FanoutCache
from tempfile import TemporaryDirectory
with TemporaryDirectory() as p:
 with FanoutCache(p,shards=2) as c:
  with c.transact(): c.set('small',b'ok'); c.set('large',b'x'*65536)
  assert c['small']==b'ok' and len(c['large'])==65536
print("baseline OK")
