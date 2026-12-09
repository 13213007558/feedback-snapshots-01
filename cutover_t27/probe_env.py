import os, sys, json, time
print("python", sys.version)
print("cwd", os.getcwd(), "PYTHONPATH", os.environ.get("PYTHONPATH"))
for k in ("LAB_OLD_HOST","LAB_OLD_PORT","LAB_NEW_HOST","LAB_NEW_PORT","LAB_USER","LAB_PEERS","LAB_EXPERIMENT"):
    print(k, "=", os.environ.get(k))
import kombu
print("kombu", kombu.__version__, kombu.__file__)
import redis
print("redis-py", redis.__version__)
for side in ("OLD","NEW"):
    host=os.environ[f"LAB_{side}_HOST"]; port=int(os.environ[f"LAB_{side}_PORT"])
    t=time.time()
    r=redis.Redis(host=host, port=port, socket_timeout=5, socket_connect_timeout=5)
    print(side, "ping", r.ping(), "info server", r.info("server").get("redis_version"), "rtt_ms", round((time.time()-t)*1000,1))
    print(side, "dbsize", r.dbsize())
from kombu import Connection
for side in ("old","new"):
    host=os.environ[f"LAB_{side.upper()}_HOST"]; port=os.environ[f"LAB_{side.upper()}_PORT"]
    url=f"redis://{host}:{port}/0"
    with Connection(url, transport_options={"visibility_timeout": 5}) as c:
        ch=c.channel()
        print("kombu channel", side, type(ch).__name__, "vis", ch.visibility_timeout, "unacked", ch.unacked_key, ch.unacked_index_key)
        q=ch.Queue("probe_t27")
        q.delete()
        sq=c.SimpleQueue("probe_t27")
        sq.put({"hello": side})
        m=sq.get(block=True, timeout=5)
        print("simple get", side, m.payload, m.delivery_tag)
        m.ack(); sq.close()
print("PROBE OK")
