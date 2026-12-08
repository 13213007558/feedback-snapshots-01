import socket, sys, time, threading
sys.path.insert(0, "/work")
from lab_r7.dns_fixture import DnsServer, build_a_response

print("python", sys.version)
import threading as t
print("ThreadHandle:", getattr(__import__("_thread"), "ThreadHandle", None))

srv = DnsServer("UNIT", "127.0.0.1",
                records={"stream.r7lab": "127.0.0.1", "cut.r7lab": "10.66.0.1"},
                drop_suffixes=(".old.r7lab",),
                delay={"cut.r7lab": 1.0})
srv.start()
time.sleep(0.3)
print("server address:", srv.address, "alive:", srv.is_alive())

def query(qname, qtype=1, port=53, ip="127.0.0.1", timeout=3):
    # build a minimal query
    labels = b"".join(bytes([len(l)]) + l.encode() for l in qname.split(".")) + b"\x00"
    q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + labels + struct_pack(qtype)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    s.sendto(q, (ip, port))
    try:
        data, addr = s.recvfrom(4096)
        print("  reply %d bytes for %s: %s" % (len(data), qname, data.hex()[:120]))
        return data
    except Exception as e:
        print("  NO REPLY for %s: %r" % (qname, e))
        return None
    finally:
        s.close()

def struct_pack(qtype):
    import struct
    return struct.pack("!HH", qtype, 1)

print("--- immediate stream query ---")
query("stream.r7lab")
time.sleep(0.2)
print("--- dropped query ---")
query("drop00.old.r7lab")
time.sleep(0.2)
print("--- delayed cut query (wait 2s) ---")
query("cut.r7lab", timeout=3)
time.sleep(0.3)
print("queries logged:", [(q["qname"], q["action"]) for q in srv.queries])
srv.stop()
time.sleep(0.4)
print("server alive after stop:", srv.is_alive())
print("PROBE DONE")
