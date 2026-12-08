import msgpack
from msgpack import fallback
v={'bin':b'demo','time':msgpack.Timestamp(1,2)}; raw=msgpack.packb(v)
assert msgpack.unpackb(raw)==v and fallback.unpackb(raw)==v
print("baseline OK")
