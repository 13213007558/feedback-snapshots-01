import nats
from nats.js import api,kv,object_store
assert api.StreamConfig(name='events').name=='events' and kv.KeyValue and object_store.ObjectStore
print("baseline OK")
