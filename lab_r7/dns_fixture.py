"""Programmable authoritative DNS fixtures for the SS-261208-R07 cutover drill.

Two loopback DNS servers stand in for the two resolver generations:

* ``OLD`` binds ``127.0.0.1:53`` and reproduces a faulty configuration:
  queries for ``drop*.old.r7lab`` are silently discarded (the native resolver
  waits out its timeout), and queries for the shared cutover name
  ``cut.r7lab`` are answered *late* with the old-generation address.
* ``NEW`` binds ``127.0.0.2:53`` and answers every name immediately with the
  new-generation address.

The servers are plain blocking UDP servers running on native threads (test
infrastructure); the system under test is gevent's thread resolver plus the
hub ThreadPool. Every received query is recorded with a monotonic timestamp
so the DNS logs are ground truth for which generation a packet reached.
"""
from __future__ import annotations

import json
import socket
import struct
import threading
import time
import traceback
from pathlib import Path
from typing import Dict, List, Optional, Tuple

DNS_PORT = 53


def parse_question(data: bytes) -> Tuple[str, int, bytes]:
    """Parse the first question; return (qname, qtype, raw_question_bytes)."""
    try:
        offset = 12
        labels: List[str] = []
        while True:
            length = data[offset]
            offset += 1
            if length == 0:
                break
            labels.append(data[offset:offset + length].decode("ascii", "replace"))
            offset += length
        qtype, _qclass = struct.unpack_from("!HH", data, offset)
        question_end = offset + 4
        return ".".join(labels), qtype, data[12:question_end]
    except Exception:  # noqa: BLE001 - malformed packets must not kill a server
        return "<unparsable>", 0, b""


def build_a_response(query: bytes, qname: str, qtype: int,
                     ip: Optional[str], ttl: int = 60) -> bytes:
    qid = struct.unpack("!H", query[:2])[0]
    _qname, _qtype, question = parse_question(query)
    if qtype == 1 and ip is not None:
        # Name pointer to the question name at offset 12, then A record.
        answer = struct.pack("!HHHIH", 0xC00C, 1, 1, ttl, 4) + socket.inet_aton(ip)
        header = struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0)
    else:
        # AAAA / unknown type: NOERROR with no answer records.
        header = struct.pack("!HHHHHH", qid, 0x8180, 1, 0, 0, 0)
        answer = b""
    return header + question + answer


class DnsServer(threading.Thread):
    """A tiny authoritative UDP DNS server with scripted fault behaviour."""

    def __init__(self, tag: str, bind_ip: str,
                 records: Optional[Dict[str, str]] = None,
                 drop_suffixes: Optional[Tuple[str, ...]] = None,
                 delay: Optional[Dict[str, float]] = None,
                 wildcard_suffix: Optional[str] = None,
                 wildcard_ip_prefix: str = "10.66.0.",
                 port: int = DNS_PORT,
                 clock=time.monotonic):
        super().__init__(daemon=True, name="dns-fixture-%s" % tag)
        self.tag = tag
        self.bind_ip = bind_ip
        self.port = port
        self.records: Dict[str, str] = dict(records or {})
        self.drop_suffixes = tuple(drop_suffixes or ())
        self.delay: Dict[str, float] = dict(delay or {})
        self.wildcard_suffix = wildcard_suffix
        self.wildcard_ip_prefix = wildcard_ip_prefix
        self._clock = clock
        self.t0 = clock()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((bind_ip, port))
        self.sock.settimeout(0.25)
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self.queries: List[Dict] = []
        self.replies = 0
        self.dropped = 0
        self.late_replies = 0

    @property
    def address(self) -> Tuple[str, int]:
        return self.sock.getsockname()

    def stop(self) -> None:
        self._stop_event.set()

    def wait_until_query_count(self, minimum: int, timeout: float) -> int:
        deadline = self._clock() + timeout
        while self._clock() < deadline:
            with self._lock:
                count = len(self.queries)
            if count >= minimum:
                return count
            time.sleep(0.05)
        with self._lock:
            return len(self.queries)

    def _record(self, entry: Dict) -> None:
        with self._lock:
            self.queries.append(entry)

    def _answer_ip(self, qname: str) -> Optional[str]:
        if qname in self.records:
            return self.records[qname]
        if self.wildcard_suffix and qname.endswith(self.wildcard_suffix):
            prefix = qname[:-len(self.wildcard_suffix)].strip(".")
            # Use the first (per-query unique) label and always emit a
            # canonical four-octet address (a three-part string would be
            # folded by inet_aton and collide with 10.66.0.x).
            first_label = prefix.split(".")[0]
            digits = "".join(ch for ch in first_label if ch.isdigit()) or "1"
            last_octet = 1 + (int(digits) % 250)
            return "%s1.%d" % (self.wildcard_ip_prefix, last_octet)
        return None

    def _is_dropped(self, qname: str) -> bool:
        return any(qname == s or qname.endswith("." + s) or qname.endswith(s)
                   for s in self.drop_suffixes)

    def _send(self, query: bytes, addr: Tuple[str, int], qname: str,
              qtype: int, ip: Optional[str]) -> None:
        response = build_a_response(query, qname, qtype, ip)
        self.sock.sendto(response, addr)
        self.replies += 1

    def _process_packet(self, data: bytes, addr: Tuple[str, int]) -> None:
        qname, qtype, _question = parse_question(data)
        entry = {
            "gen_server": self.tag,
            "t": round(self._clock() - self.t0, 4),
            "qname": qname,
            "qtype": qtype,
            "peer": addr[0],
            "tid": threading.get_ident(),
            "action": "answer",
        }
        if qtype == 1 and self._is_dropped(qname):
            # Fault: receive the query (ground-truth evidence) but never reply.
            entry["action"] = "dropped"
            self.dropped += 1
            self._record(entry)
            return
        delay_s = self.delay.get(qname, 0.0)
        ip = self._answer_ip(qname)
        if delay_s > 0:
            entry["action"] = "late_answer"
            entry["delay_s"] = delay_s
            entry["answer_ip"] = ip
            self.late_replies += 1
            self._record(entry)

            def _late() -> None:
                time.sleep(delay_s)
                try:
                    self._send(data, addr, qname, qtype, ip)
                except OSError:
                    pass
                entry["replied_at"] = round(self._clock() - self.t0, 4)
            threading.Thread(target=_late, daemon=True,
                             name="dns-late-%s" % self.tag).start()
            return
        entry["answer_ip"] = ip
        self._record(entry)
        try:
            self._send(data, addr, qname, qtype, ip)
        except OSError as exc:  # noqa: BLE001
            entry["send_error"] = repr(exc)

    def run(self) -> None:
        while not self._stop_event.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                if self._stop_event.is_set():
                    break
                continue
            try:
                self._process_packet(data, addr)
            except Exception as exc:  # noqa: BLE001 - keep the fixture alive
                print("dns-fixture-%s handler error: %r" % (self.tag, exc),
                      flush=True)
                traceback.print_exc()
        try:
            self.sock.close()
        except OSError:
            pass

    def dump_jsonl(self, path: Path) -> None:
        path.write_text(
            "\n".join(json.dumps(q, ensure_ascii=False) for q in self.queries)
            + ("\n" if self.queries else ""),
            encoding="utf-8")
