"""Resolver-generation handoff for the SS-261208-R07 drill.

The test service treats every resolver configuration as an immutable
*generation*. A lookup snapshots the generation active when it is issued and
keeps its own outcome (success or timeout). When the native worker thread
eventually returns -- possibly with a slow answer from the old configuration
after the cutover -- the :class:`ResultLedger` applies a generation CAS: an
answer from an older generation is recorded as ``stale_discarded`` and can
never overwrite a result already published under the new generation.

The blocking name resolution itself runs on gevent's Hub ThreadPool through
the same native ``_socket.getaddrinfo`` callable that
``gevent.resolver.thread.Resolver`` uses (``src/gevent/resolver/thread.py``).
"""
from __future__ import annotations

import os
import socket
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import _socket

import gevent
from gevent.resolver.thread import Resolver as ThreadResolver
from gevent.timeout import Timeout as GTimeout

RESOLV_CONF = Path("/etc/resolv.conf")


@dataclass(frozen=True)
class ResolverConfig:
    generation: int
    label: str
    nameserver: str
    resolv_options: str
    note: str = ""

    def resolv_text(self) -> str:
        return (
            "# managed by lab_r7 SS-261208-R07 (do not edit during drill)\n"
            "nameserver %s\n"
            "options %s\n" % (self.nameserver, self.resolv_options)
        )


OLD_CONFIG = ResolverConfig(
    generation=1,
    label="OLD-faulty",
    nameserver="127.0.0.1",
    resolv_options="timeout:8 attempts:1",
    note="drops drop*.old.r7lab; answers cut.r7lab 6s late with 10.66.0.1",
)
NEW_CONFIG = ResolverConfig(
    generation=2,
    label="NEW-healthy",
    nameserver="127.0.0.2",
    resolv_options="timeout:1 attempts:1",
    note="answers all names immediately with 10.66.x addresses",
)


class ResolvConfigManager:
    """Swap /etc/resolv.conf in place and track the active generation."""

    def __init__(self, path: Path = RESOLV_CONF, clock=time.monotonic):
        self.path = path
        self._clock = clock
        self.t0 = clock()
        self.original_bytes = path.read_bytes() if path.exists() else b""
        self.current: Optional[ResolverConfig] = None
        self.events: List[Dict[str, Any]] = []
        self._lock = threading.Lock()

    def _event(self, kind: str, cfg: Optional[ResolverConfig], **extra: Any) -> None:
        rec = {"t": round(self._clock() - self.t0, 4), "kind": kind}
        if cfg is not None:
            rec["generation"] = cfg.generation
            rec["label"] = cfg.label
            rec["nameserver"] = cfg.nameserver
        rec.update(extra)
        self.events.append(rec)

    def activate(self, cfg: ResolverConfig) -> None:
        text = cfg.resolv_text()
        # In-place rewrite: /etc/resolv.conf can be a bind-mounted file where
        # rename(2) fails with EBUSY. Truncate+write keeps the inode/mount.
        with open(self.path, "r+", encoding="utf-8") as fh:
            fh.seek(0)
            fh.write(text)
            fh.truncate()
            fh.flush()
            os.fsync(fh.fileno())
        with self._lock:
            self.current = cfg
        self._event("config_activated", cfg, content=text.strip().replace("\n", " | "))

    def restore(self) -> None:
        try:
            with open(self.path, "wb") as fh:
                fh.write(self.original_bytes)
                fh.flush()
                os.fsync(fh.fileno())
            self._event("resolv_conf_restored", None,
                        content=self.original_bytes.decode("utf-8", "replace").strip())
        except Exception as exc:  # noqa: BLE001
            self._event("resolv_restore_failed", None, error=repr(exc))


def extract_ipv4(getaddrinfo_result: List[tuple]) -> List[str]:
    ips: List[str] = []
    for item in getaddrinfo_result or []:
        sockaddr = item[4]
        if item[0] == socket.AF_INET and sockaddr:
            ip = sockaddr[0]
            if ip not in ips:
                ips.append(ip)
    return ips


@dataclass
class LookupRecord:
    lookup_id: str
    name: str
    generation: int
    kind: str                 # old_wave | cut_witness | new_wave | p99 | stream
    deadline_s: float
    native_wait_s: float
    issued_mono: float = 0.0
    submitted: bool = False
    app_outcome: str = "pending"   # ok | timeout | error
    phase: str = ""                # pool_slot_wait | resolution_wait | direct
    app_latency_ms: Optional[float] = None
    app_ips: List[str] = field(default_factory=list)
    app_error: str = ""
    native_outcome: str = "pending"  # ok | timeout | error | not_submitted
    native_ips: List[str] = field(default_factory=list)
    native_error: str = ""
    native_return_mono: Optional[float] = None
    settled_mono: Optional[float] = None
    ledger_verdict: str = "pending"  # published | stale_discarded | not_published
    returned_generation: Optional[int] = None
    greenlet: Any = None
    ar: Any = None

    def to_dict(self) -> Dict[str, Any]:
        data = dict(self.__dict__)
        data.pop("greenlet", None)
        data.pop("ar", None)
        return data


class ResultLedger:
    """Generation-CAS table of the service's current resolution results."""

    def __init__(self, config_manager: ResolvConfigManager, clock=time.monotonic):
        self.config = config_manager
        self._clock = clock
        self.t0 = config_manager.t0
        self.current_success: Dict[str, Dict[str, Any]] = {}
        self.records: List[LookupRecord] = []
        self.stale_discarded: List[Dict[str, Any]] = []
        self.publish_events: List[Dict[str, Any]] = []

    def _now(self) -> float:
        return round(self._clock() - self.t0, 4)

    def guard_publish(self, name: str, generation: int, ip: str,
                       lookup_id: str) -> str:
        """CAS publish. Returns 'published' or 'stale_discarded'."""
        existing = self.current_success.get(name)
        if existing is not None and existing["generation"] > generation:
            verdict = "stale_discarded"
            self.stale_discarded.append({
                "t": self._now(), "name": name,
                "incoming_generation": generation, "incoming_ip": ip,
                "lookup_id": lookup_id,
                "existing_generation": existing["generation"],
                "existing_ip": existing["ip"],
                "reason": "older_generation_cannot_overwrite_newer_success",
            })
            return verdict
        if self.config.current is not None and generation != self.config.current.generation:
            verdict = "stale_discarded"
            self.stale_discarded.append({
                "t": self._now(), "name": name,
                "incoming_generation": generation, "incoming_ip": ip,
                "lookup_id": lookup_id,
                "current_generation": self.config.current.generation,
                "current_label": self.config.current.label,
                "reason": "generation_is_not_active",
            })
            return verdict
        self.current_success[name] = {
            "generation": generation, "ip": ip,
            "lookup_id": lookup_id, "at": self._now(),
        }
        self.publish_events.append({
            "t": self._now(), "name": name, "generation": generation,
            "ip": ip, "lookup_id": lookup_id,
        })
        return "published"

    def complete(self, rec: LookupRecord) -> None:
        """Apply the generation guard to a settled lookup's native result."""
        rec.settled_mono = self._clock()
        if rec.native_outcome != "ok" or not rec.native_ips:
            rec.ledger_verdict = "not_published"
            return
        ip = rec.native_ips[0]
        rec.returned_generation = rec.generation
        verdict = self.guard_publish(rec.name, rec.generation, ip, rec.lookup_id)
        rec.ledger_verdict = verdict


class LookupManager:
    """Issues generation-tagged bounded lookups on the gevent Hub pool."""

    def __init__(self, config_manager: ResolvConfigManager,
                 ledger: ResultLedger, clock=time.monotonic):
        self.config = config_manager
        self.ledger = ledger
        self._clock = clock
        self.hub = gevent.get_hub()
        # Explicitly use the pinned thread resolver; its pool is hub.threadpool.
        self.resolver = ThreadResolver(self.hub)
        self.pool = self.hub.threadpool
        self._counter = 0
        self._lock = threading.Lock()
        self.issued = 0
        self.settled = 0

    def snapshot(self) -> Dict[str, Any]:
        return {
            "t": round(self._clock() - self.config.t0, 4),
            "proc_tasks": self.proc_task_count(),
            "threading_active": threading.active_count(),
            "pool_size": self.pool.size,
            "pool_maxsize": self.pool.maxsize,
            "pool_unfinished": len(self.pool),
            "lookup_issued": self.issued,
            "lookup_settled": self.settled,
            "active_generation": (self.config.current.generation
                                 if self.config.current else None),
        }

    @staticmethod
    def proc_task_count() -> int:
        try:
            return len(os.listdir("/proc/self/task"))
        except OSError:
            return -1

    def _new_id(self, kind: str) -> str:
        with self._lock:
            self._counter += 1
            return "%s-%03d" % (kind, self._counter)

    def start_lookup(self, name: str, *, kind: str, deadline_s: float,
                     native_wait_s: float,
                     generation: Optional[int] = None) -> LookupRecord:
        gen = generation if generation is not None else (
            self.config.current.generation if self.config.current else 0)
        rec = LookupRecord(
            lookup_id=self._new_id(kind), name=name, generation=gen,
            kind=kind, deadline_s=deadline_s, native_wait_s=native_wait_s,
            issued_mono=self._clock(),
        )
        self.ledger.records.append(rec)
        self.issued += 1
        rec.greenlet = gevent.spawn(self._run_lookup, rec)
        return rec

    def _run_lookup(self, rec: LookupRecord) -> None:
        try:
            try:
                with GTimeout(rec.deadline_s):
                    rec.ar = self.pool.spawn(
                        _socket.getaddrinfo, rec.name, 80,
                        socket.AF_INET, socket.SOCK_STREAM)
                    rec.submitted = True
                    value = rec.ar.get()
                rec.app_outcome = "ok"
                rec.app_latency_ms = round(
                    (self._clock() - rec.issued_mono) * 1000.0, 3)
                rec.app_ips = extract_ipv4(value)
            except GTimeout:
                rec.app_outcome = "timeout"
                rec.app_latency_ms = round(rec.deadline_s * 1000.0, 3)
                rec.phase = "resolution_wait" if rec.submitted else "pool_slot_wait"
            except Exception as exc:  # noqa: BLE001 - recorded per lookup
                rec.app_outcome = "error"
                rec.app_error = repr(exc)
                rec.app_latency_ms = round(
                    (self._clock() - rec.issued_mono) * 1000.0, 3)
                rec.phase = "direct"
            # Observe the definitive native settlement (the worker thread keeps
            # running after an application-level timeout).
            if rec.ar is not None:
                try:
                    native_value = rec.ar.get(timeout=rec.native_wait_s)
                    rec.native_outcome = "ok"
                    rec.native_ips = extract_ipv4(native_value)
                    rec.native_return_mono = self._clock()
                except GTimeout:
                    rec.native_outcome = "timeout"
                except Exception as exc:  # noqa: BLE001
                    rec.native_outcome = "error"
                    rec.native_error = repr(exc)
                    rec.native_return_mono = self._clock()
            else:
                rec.native_outcome = "not_submitted"
            self.ledger.complete(rec)
            self.settled += 1
        except Exception as exc:  # noqa: BLE001 - never kill the drill greenlet
            rec.app_error = rec.app_error or ("runner:%r" % exc)
            rec.native_outcome = "error"
            self.ledger.complete(rec)

    def timed_resolve(self, name: str, timeout_s: float = 5.0) -> Dict[str, Any]:
        """Single ordinary lookup with precise client-side latency."""
        started = self._clock()
        ar = self.pool.spawn(
            _socket.getaddrinfo, name, 80, socket.AF_INET, socket.SOCK_STREAM)
        value = ar.get(timeout=timeout_s)
        latency_ms = (self._clock() - started) * 1000.0
        return {"name": name, "latency_ms": round(latency_ms, 3),
                "ips": extract_ipv4(value)}

    def resolve_via_public_resolver(self, name: str, timeout_s: float = 3.0):
        """Exercise gevent.resolver.thread.Resolver.getaddrinfo directly."""
        with GTimeout(timeout_s):
            return self.resolver.getaddrinfo(
                name, 80, socket.AF_INET, socket.SOCK_STREAM)
