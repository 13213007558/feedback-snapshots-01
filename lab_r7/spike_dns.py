"""Mechanics spike for SS-261208-R07: validate runtime resolv.conf cutover
followed by gevent thread resolver, in-flight pinning, and strace visibility.

Run inside the Linux lab:
  python3 lab_r7/spike_dns.py
"""
import json
import os
import socket
import struct
import threading
import time
from pathlib import Path

import gevent
from gevent.resolver.thread import Resolver
from gevent.timeout import Timeout

ART = Path(__file__).resolve().parents[1] / "artifacts-r7"
ART.mkdir(exist_ok=True)

ORIG_RESOLV = Path("/etc/resolv.conf")
SAVED = ORIG_RESOLV.read_bytes() if ORIG_RESOLV.exists() else b""

LOG = {"old_server": [], "new_server": []}
LOG_LOCK = threading.Lock()


def parse_question(data):
    """Return (qname, qtype, question_bytes, qend_offset)."""
    try:
        off = 12
        labels = []
        while True:
            n = data[off]
            off += 1
            if n == 0:
                break
            labels.append(data[off:off + n].decode("ascii", "replace"))
            off += n
        qname = ".".join(labels)
        qtype, qclass = struct.unpack_from("!HH", data, off)
        qend = off + 4
        return qname, qtype, data[12:qend], qend
    except Exception as exc:  # noqa: BLE001
        return "<parse-error:%s>" % exc, 0, b"", 12


def build_response(query, qname, qtype, ip_bytes, ttl=30):
    qid = query[:2]
    if qtype == 1 and ip_bytes is not None:
        answer = (
            struct.pack("!HHHIH", 0xC00C, 1, 1, ttl, 4)
            + ip_bytes
        )
        header = struct.pack("!HHHHHH", struct.unpack("!H", qid)[0],
                             0x8180, 1, 1, 0, 0)
    else:
        # AAAA or anything else: NOERROR with zero answers.
        header = struct.pack("!HHHHHH", struct.unpack("!H", qid)[0],
                             0x8180, 1, 0, 0, 0)
        answer = b""
    _, _, question, _ = parse_question(query)
    return header + question + answer


def ipb(text):
    return socket.inet_aton(text)


class DnsFixture(threading.Thread):
    def __init__(self, tag, bind_ip, port, answers, delay_names=None, delay=4.0):
        super().__init__(daemon=True, name="dns-%s" % tag)
        self.tag = tag
        self.bind = (bind_ip, port)
        self.answers = answers  # qname -> ip str
        self.delay_names = delay_names or {}
        self.delay = delay
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(self.bind)
        self.sock.settimeout(0.5)
        self._stop = False
        self.query_count = 0

    def stop(self):
        self._stop = True

    def run(self):
        while not self._stop:
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            self.query_count += 1
            qname, qtype, _, _ = parse_question(data)
            rec = {"t": round(time.monotonic() - T0, 3), "qname": qname,
                   "qtype": qtype, "peer": addr[0], "id": self.query_count}
            with LOG_LOCK:
                LOG[self.tag].append(rec)
            delay = self.delay_names.get(qname, 0.0)
            if delay:
                def late(data=data, addr=addr, qname=qname, qtype=qtype,
                         delay=delay, rec=rec):
                    time.sleep(delay)
                    ip = self.answers.get(qname)
                    resp = build_response(data, qname, qtype,
                                          ipb(ip) if ip else None)
                    try:
                        self.sock.sendto(resp, addr)
                    except OSError:
                        pass
                    rec["replied_at"] = round(time.monotonic() - T0, 3)
                    rec["late"] = delay
                threading.Thread(target=late, daemon=True,
                                 name="dns-%s-late" % self.tag).start()
            else:
                try:
                    ip = self.answers.get(qname)
                    resp = build_response(data, qname, qtype,
                                          ipb(ip) if ip else None)
                    self.sock.sendto(resp, addr)
                except Exception as exc:  # noqa: BLE001
                    print("dns-%s answer error: %r" % (self.tag, exc),
                          flush=True)


def write_resolv(content):
    # In-place write: /etc/resolv.conf may be a bind mount (rename would EBUSY).
    with open(ORIG_RESOLV, "r+") as fh:
        fh.seek(0)
        fh.write(content)
        fh.truncate()
        fh.flush()
        os.fsync(fh.fileno())


def task_count():
    try:
        return len(os.listdir("/proc/self/task"))
    except OSError:
        return -1


def main():
    global T0
    T0 = time.monotonic()
    report = {"steps": []}

    def step(name, **kw):
        rec = {"t": round(time.monotonic() - T0, 3), "step": name}
        rec.update(kw)
        report["steps"].append(rec)
        print("[%.2f] %s %s" % (rec["t"], name, kw), flush=True)

    print("python", os.sys.version, "gevent", gevent.__version__,
          gevent.__file__, flush=True)
    print("resolv.conf before:\n" + SAVED.decode("utf-8", "replace"), flush=True)
    print("task_count baseline:", task_count(), flush=True)

    old = DnsFixture("old_server", "127.0.0.1", 53,
                     {"old.spike": "1.2.3.4", "cut.spike": "5.6.7.8"},
                     delay_names={"cut.spike": 4.0})
    new = DnsFixture("new_server", "127.0.0.2", 53,
                     {"new.spike": "9.10.11.12", "cut.spike": "99.99.99.99"})
    old.start(); new.start()
    time.sleep(0.3)
    step("fixtures_up", old_bind=str(old.bind), new_bind=str(new.bind),
         tasks=task_count())

    resolver = Resolver()
    step("resolver", resolver_repr=repr(resolver),
         pool_size=resolver.pool.size,
         pool_max=resolver.pool.maxsize)

    # OLD config
    write_resolv("nameserver 127.0.0.1\noptions timeout:1 attempts:1\n")
    time.sleep(0.2)
    step("resolv_old_written", content=ORIG_RESOLV.read_text().strip())

    t = time.monotonic()
    try:
        ai = resolver.getaddrinfo("old.spike", 80, socket.AF_INET,
                                  socket.SOCK_STREAM)
        step("old_lookup_ok", ms=round((time.monotonic() - t) * 1000, 1),
             addrs=sorted({a[4][0] for a in ai}))
    except Exception as exc:  # noqa: BLE001
        step("old_lookup_fail", error=repr(exc))

    # Issue cut.spike under OLD with a short app deadline; OLD answers late.
    ar = resolver.pool.spawn(__import__("_socket").getaddrinfo,
                             "cut.spike", 80, socket.AF_INET,
                             socket.SOCK_STREAM)
    issued = time.monotonic()
    app_outcome = None
    try:
        ar.get(timeout=1.5)
        app_outcome = "ok"
    except Timeout:
        app_outcome = "timeout"
    except Exception as exc:  # noqa: BLE001
        app_outcome = "error:%r" % exc
    step("cut_old_issued", app_outcome=app_outcome,
         deadline_s=1.5, since_issue=round(time.monotonic() - issued, 2))

    # Switch to NEW while the old cut query is still in flight.
    time.sleep(0.5)
    write_resolv("nameserver 127.0.0.2\noptions timeout:1 attempts:1\n")
    step("cutover_to_new", content=ORIG_RESOLV.read_text().strip())
    time.sleep(0.3)

    t = time.monotonic()
    try:
        ai = resolver.getaddrinfo("cut.spike", 80, socket.AF_INET,
                                  socket.SOCK_STREAM)
        step("cut_new_lookup_ok", ms=round((time.monotonic() - t) * 1000, 1),
             addrs=sorted({a[4][0] for a in ai}))
    except Exception as exc:  # noqa: BLE001
        step("cut_new_lookup_fail", error=repr(exc))

    t = time.monotonic()
    try:
        ai = resolver.getaddrinfo("new.spike", 80, socket.AF_INET,
                                  socket.SOCK_STREAM)
        step("new_lookup_ok", ms=round((time.monotonic() - t) * 1000, 1),
             addrs=sorted({a[4][0] for a in ai}))
    except Exception as exc:  # noqa: BLE001
        step("new_lookup_fail", error=repr(exc))

    # Wait for the OLD late answer to land in the abandoned pool task.
    try:
        val = ar.get(timeout=6.0)
        step("old_late_native_returned",
             waited_s=round(time.monotonic() - issued, 2),
             addrs=sorted({a[4][0] for a in val}))
    except Exception as exc:  # noqa: BLE001
        step("old_late_wait_fail", error=repr(exc))

    time.sleep(0.5)
    step("server_logs", logs=LOG, old_count=old.query_count,
         new_count=new.query_count, tasks=task_count(),
         pool_size=resolver.pool.size, pool_tasks=len(resolver.pool))

    # restore
    try:
        ORIG_RESOLV.write_bytes(SAVED)
        step("resolv_restored")
    except Exception as exc:  # noqa: BLE001
        step("resolv_restore_fail", error=repr(exc))

    old.stop(); new.stop()
    time.sleep(0.8)
    step("final_tasks", tasks=task_count(), pool_size=resolver.pool.size)

    (ART / "spike.json").write_text(json.dumps(report, indent=2,
                                               ensure_ascii=False),
                                    encoding="utf-8")
    print("SPIKE DONE; artifact:", ART / "spike.json", flush=True)


if __name__ == "__main__":
    main()
