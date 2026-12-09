"""Endpoints and the cutover manager built on the versioned protocol."""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from redis import Redis
from redis.exceptions import RedisError

from .protocol import (
    CHANGE_APPLIED,
    CHANGE_DUPLICATE,
    CHANGE_FENCED,
    CHANGE_STALE,
    Change,
    Receipt,
    now_ms,
)

SIDES = ("old", "new")


class CutoverError(RuntimeError):
    """A cutover operation could not be completed safely."""


class FencedError(CutoverError):
    """The contacted deployment is fenced as the outgoing authority."""


@dataclass(frozen=True, slots=True)
class Keys:
    """Key layout for one registered hash migration experiment."""

    prefix: str

    @property
    def data(self) -> str:
        return f"{self.prefix}:devreg"

    @property
    def meta(self) -> str:
        return f"{self.prefix}:devreg:ver"

    @property
    def control(self) -> str:
        return f"{self.prefix}:ctl"

    @property
    def fence(self) -> str:
        return f"{self.prefix}:fence"

    def idem(self, change_id: str) -> str:
        return f"{self.prefix}:idem:{change_id}"

    def mem_data(self, tag: str) -> str:
        return f"{self.prefix}:mem-{tag}:devreg"

    def mem_meta(self, tag: str) -> str:
        return f"{self.prefix}:mem-{tag}:devreg:ver"


@dataclass(slots=True)
class FieldState:
    value: Optional[bytes]
    pxat_ms: Optional[int]  # absolute ms; -1 means persisted; None means missing


@dataclass(slots=True)
class ReconcileReport:
    source: str
    target: str
    checked: int = 0
    aligned: int = 0
    applied: int = 0
    tombstones: int = 0
    stale_skips: int = 0
    errors: list[str] = field(default_factory=list)
    decisions: list[dict[str, Any]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


class WriteStats:
    """Thread-safe latency/result accumulation for one writer process."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.samples_ms: list[float] = []
        self.accepted = 0
        self.failures = 0
        self.fanout_lag = 0
        self.fenced_redirects = 0
        self.error_kinds: dict[str, int] = {}

    def record_success(self, latency_ms: float) -> None:
        with self._lock:
            self.samples_ms.append(latency_ms)
            self.accepted += 1

    def record_failure(self, exc: BaseException) -> None:
        kind = type(exc).__name__
        with self._lock:
            self.failures += 1
            self.error_kinds[kind] = self.error_kinds.get(kind, 0) + 1

    def record_fanout_lag(self) -> None:
        with self._lock:
            self.fanout_lag += 1

    def record_redirect(self) -> None:
        with self._lock:
            self.fenced_redirects += 1

    @staticmethod
    def percentile(sorted_values: list[float], q: float) -> float:
        if not sorted_values:
            return 0.0
        if len(sorted_values) == 1:
            return sorted_values[0]
        pos = (len(sorted_values) - 1) * q
        lo = int(pos)
        hi = min(lo + 1, len(sorted_values) - 1)
        frac = pos - lo
        return sorted_values[lo] * (1 - frac) + sorted_values[hi] * frac

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            values = sorted(self.samples_ms)
            return {
                "accepted": self.accepted,
                "failures": self.failures,
                "fanout_lag": self.fanout_lag,
                "fenced_redirects": self.fenced_redirects,
                "error_kinds": dict(self.error_kinds),
                "count": len(values),
                "p50_ms": round(self.percentile(values, 0.50), 4),
                "p95_ms": round(self.percentile(values, 0.95), 4),
                "p99_ms": round(self.percentile(values, 0.99), 4),
                "max_ms": round(values[-1], 4) if values else 0.0,
                "samples_ms": [round(v, 4) for v in values],
            }


class Endpoint:
    """One independent Redis deployment in the cutover pair."""

    def __init__(self, side: str, client: Redis) -> None:
        if side not in SIDES:
            raise ValueError(f"side must be one of {SIDES}, got {side!r}")
        self.side = side
        self.client = client

    @classmethod
    def from_env(cls, side: str, *, socket_timeout: float = 10.0) -> "Endpoint":
        host = os.environ[f"LAB_{side.upper()}_HOST"]
        port = int(os.environ[f"LAB_{side.upper()}_PORT"])
        client = Redis(
            host=host,
            port=port,
            socket_connect_timeout=5.0,
            socket_timeout=socket_timeout,
            decode_responses=False,
        )
        return cls(side, client)

    @classmethod
    def from_url(cls, side: str, url: str) -> "Endpoint":
        return cls(
            side, Redis.from_url(url, socket_timeout=10.0, decode_responses=False)
        )

    def ping(self) -> bool:
        return bool(self.client.ping())

    def server_info(self) -> dict[str, Any]:
        return self.client.info("server")

    def apply_authority(self, keys: Keys, change: Change) -> tuple[int, int]:
        result = self.client.eval(
            _AUTHORITY_SCRIPT_TEXT,
            4,
            keys.data,
            keys.meta,
            keys.idem(change.change_id or ""),
            keys.fence,
            *change.authority_argv(),
        )
        code, version = result  # type: ignore[misc]
        return int(code), int(version)

    def apply_replica(
        self, keys: Keys, change: Change, version: int
    ) -> tuple[int, int]:
        result = self.client.eval(
            _REPLICA_SCRIPT_TEXT,
            3,
            keys.data,
            keys.meta,
            keys.idem(change.change_id or ""),
            *change.replica_argv(version),
        )
        code, current = result  # type: ignore[misc]
        return int(code), int(current)

    def get_control(self, keys: Keys) -> Optional[dict[str, Any]]:
        raw = self.client.get(keys.control)
        if raw is None:
            return None
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        return json.loads(raw)

    def set_control(self, keys: Keys, payload: dict[str, Any]) -> None:
        self.client.set(keys.control, json.dumps(payload, separators=(",", ":")))

    def set_fence(self, keys: Keys, generation: int) -> None:
        self.client.set(keys.fence, str(generation))

    def clear_fence(self, keys: Keys) -> None:
        self.client.delete(keys.fence)

    def is_fenced(self, keys: Keys) -> bool:
        return bool(self.client.exists(keys.fence))

    def meta_versions(self, keys: Keys) -> dict[str, int]:
        raw = self.client.hgetall(keys.meta)
        out: dict[str, int] = {}
        for raw_name, version in raw.items():
            name = raw_name.decode("utf-8") if isinstance(raw_name, bytes) else raw_name
            out[name] = int(version)
        return out

    def scan_field_states(self, keys: Keys) -> dict[str, FieldState]:
        """Return every data field with its value and absolute deadline."""
        states: dict[str, FieldState] = {}
        fields: list[bytes] = []
        for hfield, value in self.client.hscan_iter(keys.data, count=1000):
            name = hfield.decode("utf-8") if isinstance(hfield, bytes) else hfield
            states[name] = FieldState(
                value=value if isinstance(value, bytes) else str(value).encode(),
                pxat_ms=None,
            )
            fields.append(hfield if isinstance(hfield, bytes) else hfield.encode())
        for start in range(0, len(fields), 200):
            chunk = fields[start : start + 200]
            if not chunk:
                continue
            deadlines = self.client.hpexpiretime(keys.data, *chunk)
            for raw_field, deadline in zip(chunk, deadlines):
                name = (
                    raw_field.decode("utf-8")
                    if isinstance(raw_field, bytes)
                    else raw_field
                )
                deadline = int(deadline)
                if deadline == -2:
                    # The field vanished between HSCAN and the deadline call
                    # (lazy expiry): treat it as an already-expired tombstone,
                    # never as a persistent field to copy.
                    deadline = 0
                states[name].pxat_ms = deadline
        return states

    def field_row(self, keys: Keys, field: str) -> dict[str, Any]:
        raw_field = field.encode("utf-8")
        value = self.client.hget(keys.data, raw_field)
        deadlines = self.client.hpexpiretime(keys.data, raw_field)
        pxat = int(deadlines[0]) if deadlines else -2
        versions = self.client.hget(keys.meta, raw_field)
        return {
            "side": self.side,
            "exists": value is not None,
            "value": _preview(value),
            "pxat_ms": pxat if pxat > 0 else None,
            "ttl_remaining_ms": (pxat - now_ms()) if pxat > 0 else None,
            "meta_version": int(versions) if versions is not None else None,
            "fenced": self.is_fenced(keys),
        }

    def memory_usage(self, key: str) -> Optional[int]:
        value = self.client.memory_usage(key)
        return int(value) if value is not None else None

    def delete_keys(self, *names: str) -> int:
        if not names:
            return 0
        return int(self.client.delete(*names))


# Script texts are imported here to keep the endpoint class focused.
from .protocol import AUTHORITY_SCRIPT as _AUTHORITY_SCRIPT_TEXT  # noqa: E402
from .protocol import REPLICA_SCRIPT as _REPLICA_SCRIPT_TEXT  # noqa: E402


def _preview(value: Any, limit: int = 48) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, bytes):
        try:
            text = value.decode("utf-8")
        except UnicodeDecodeError:
            return value.hex()[: limit * 2]
    else:
        text = str(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


class CutoverManager:
    """Routes writes to the current authority and keeps both sides converged."""

    def __init__(
        self,
        old: Endpoint,
        new: Endpoint,
        prefix: str,
        *,
        poll_interval_s: float = 0.02,
        switch_settle_s: float = 0.35,
        redirect_timeout_s: float = 3.0,
    ) -> None:
        self.eps = {"old": old, "new": new}
        self.keys = Keys(prefix)
        self.poll_interval_s = poll_interval_s
        self.switch_settle_s = switch_settle_s
        self.redirect_timeout_s = redirect_timeout_s
        self.stats = WriteStats()
        self._routing_lock = threading.RLock()
        self._switch_lock = threading.Lock()
        self._active = "old"
        self._generation = 0
        self._stop = threading.Event()
        self._poller: Optional[threading.Thread] = None

    @classmethod
    def from_env(cls, prefix: str, **kwargs: Any) -> "CutoverManager":
        return cls(Endpoint.from_env("old"), Endpoint.from_env("new"), prefix, **kwargs)

    # -- lifecycle / control plane -----------------------------------------

    def bootstrap(self, active: str = "old") -> None:
        """Create the control/fence layout and start the routing poller."""
        if active not in SIDES:
            raise CutoverError(f"bad initial authority {active!r}")
        payload = {"gen": 1, "active": active, "at_ms": now_ms()}
        for side in SIDES:
            ep = self.eps[side]
            ep.clear_fence(self.keys)
            ep.set_control(self.keys, payload)
        with self._routing_lock:
            self._active = active
            self._generation = 1
        self._stop.clear()
        self._poller = threading.Thread(
            target=self._poll_control_loop, name="cutover-ctl-poll", daemon=True
        )
        self._poller.start()

    def close(self) -> None:
        self._stop.set()
        for ep in self.eps.values():
            try:
                ep.client.close()
            except Exception:
                pass

    def _poll_control_loop(self) -> None:
        while not self._stop.wait(self.poll_interval_s):
            try:
                self.refresh_control()
            except RedisError:
                continue

    def refresh_control(self) -> Optional[dict[str, Any]]:
        best: Optional[dict[str, Any]] = None
        for side in SIDES:
            try:
                payload = self.eps[side].get_control(self.keys)
            except RedisError:
                continue
            if payload is None:
                continue
            if best is None or int(payload.get("gen", 0)) > int(best.get("gen", 0)):
                best = payload
        if best is not None:
            gen = int(best.get("gen", 0))
            active = best.get("active")
            if active in SIDES:
                with self._routing_lock:
                    if gen >= self._generation:
                        self._generation = gen
                        self._active = active
        return best

    @property
    def active(self) -> str:
        with self._routing_lock:
            return self._active

    @property
    def generation(self) -> int:
        with self._routing_lock:
            return self._generation

    # -- write path ----------------------------------------------------------

    def submit(self, change: Change) -> Receipt:
        """Apply ``change`` to the current authority and fan it out.

        The authority mutation is atomic and versioned.  Fenced-outgoing
        responses trigger an immediate routing refresh and retry against the
        new authority with the same change id; transport errors are retried
        with the same idempotency key.  A replica fanout failure is counted
        and repaired by :meth:`reconcile`, never reported as a write failure
        once the authority accepted the change.
        """
        started = time.perf_counter()
        redirects = 0
        network_attempts = 0
        fenced_deadline = time.monotonic() + self.redirect_timeout_s
        while True:
            side = self.active
            authority = self.eps[side]
            try:
                code, version = authority.apply_authority(self.keys, change)
            except (RedisError, OSError) as exc:
                network_attempts += 1
                if network_attempts >= 5:
                    self.stats.record_failure(exc)
                    raise CutoverError(
                        f"authority write failed for field {change.field!r}: {exc}"
                    ) from exc
                time.sleep(min(0.05 * (2 ** (network_attempts - 1)), 0.4))
                continue

            if code == CHANGE_FENCED:
                redirects += 1
                self.stats.record_redirect()
                self.refresh_control()
                if time.monotonic() >= fenced_deadline:
                    self.stats.record_failure(CutoverError("authority remained fenced"))
                    raise FencedError(
                        f"field {change.field!r} rejected by fenced {side} authority "
                        "and no active successor became visible"
                    )
                time.sleep(self.poll_interval_s)
                continue

            if code == -2:
                exc = CutoverError(f"unknown action {change.action!r}")
                self.stats.record_failure(exc)
                raise exc

            duplicate = code == CHANGE_DUPLICATE
            if code not in (CHANGE_APPLIED, CHANGE_DUPLICATE):
                exc = CutoverError(f"authority script returned code {code}")
                self.stats.record_failure(exc)
                raise exc

            other_side = "new" if side == "old" else "old"
            replica = self.eps[other_side]
            try:
                replica.apply_replica(self.keys, change, version)
            except (RedisError, OSError):
                # The authority has accepted; reconciliation closes the gap.
                self.stats.record_fanout_lag()

            latency_ms = (time.perf_counter() - started) * 1000.0
            self.stats.record_success(latency_ms)
            return Receipt(
                field=change.field,
                version=version,
                change_id=change.change_id or "",
                side=side,
                duplicate=duplicate,
                fenced_redirects=redirects,
            )

    # -- cutover / rollback --------------------------------------------------

    def switch_authority(
        self, target: str, *, settle_s: Optional[float] = None
    ) -> dict[str, Any]:
        """Switch the authoritative side to ``target`` (``old`` or ``new``).

        Ordering that makes the switch safe while writers keep running:

        1. Version-fenced drain of the outgoing side into the incoming side.
        2. Fence the outgoing authority's write script (atomic rejection of
           any still-stale writer; those writers redirect and retry).
        3. Clear the incoming side's fence and publish the new generation on
           both control keys.
        4. Settle for routing propagation, then drain once more to cover a
           pre-fence write whose synchronous fanout was delayed.
        """
        if target not in SIDES:
            raise CutoverError(f"target must be 'old' or 'new', got {target!r}")
        with self._switch_lock:
            source = "new" if target == "old" else "old"
            source_ep = self.eps[source]
            target_ep = self.eps[target]
            generation = max(self._generation, self._poll_generation()) + 1

            first_drain = self.reconcile(source, target)

            source_ep.set_fence(self.keys, generation)
            target_ep.clear_fence(self.keys)
            payload = {"gen": generation, "active": target, "at_ms": now_ms()}
            target_ep.set_control(self.keys, payload)
            source_ep.set_control(self.keys, payload)
            with self._routing_lock:
                self._generation = generation
                self._active = target

            time.sleep(self.switch_settle_s if settle_s is None else settle_s)
            self.refresh_control()
            second_drain = self.reconcile(source, target)

            return {
                "generation": generation,
                "active": target,
                "from": source,
                "first_drain": first_drain.to_dict(),
                "second_drain": second_drain.to_dict(),
            }

    def cutover_to_new(self) -> dict[str, Any]:
        return self.switch_authority("new")

    def rollback_to_old(self) -> dict[str, Any]:
        return self.switch_authority("old")

    def _poll_generation(self) -> int:
        best = 0
        for side in SIDES:
            try:
                payload = self.eps[side].get_control(self.keys)
            except RedisError:
                continue
            if payload:
                best = max(best, int(payload.get("gen", 0)))
        return best

    # -- reconciliation ------------------------------------------------------

    def reconcile(self, source: str, target: str) -> ReconcileReport:
        """Converge ``target`` to ``source`` per field using versions."""
        if source not in SIDES or target not in SIDES or source == target:
            raise CutoverError("reconcile needs two distinct sides")
        src = self.eps[source]
        dst = self.eps[target]
        report = ReconcileReport(source=source, target=target)
        try:
            src_meta = src.meta_versions(self.keys)
            dst_meta = dst.meta_versions(self.keys)
            states = src.scan_field_states(self.keys)
        except RedisError as exc:
            report.errors.append(f"scan failed: {exc!r}")
            return report

        fields = set(src_meta) | set(states)
        for field_name in sorted(fields):
            report.checked += 1
            sver = int(src_meta.get(field_name, 0))
            tver = int(dst_meta.get(field_name, 0))
            if sver <= tver:
                report.aligned += 1
                report.decisions.append(
                    {"field": field_name, "ver": sver, "decision": "aligned"}
                )
                continue

            state = states.get(field_name)
            expired = (
                state is None
                or state.value is None
                or state.pxat_ms == 0
                or (
                    state.pxat_ms is not None
                    and state.pxat_ms > 0
                    and state.pxat_ms <= now_ms()
                )
            )
            cid = f"recon:{self.keys.prefix}:{field_name}:{sver}"
            try:
                if expired:
                    change = Change(
                        field=field_name,
                        action="delete",
                        value=None,
                        pxat_ms=None,
                        change_id=cid,
                    )
                    code, current = dst.apply_replica(self.keys, change, sver)
                    report.tombstones += 1
                    decision = (
                        "tombstone"
                        if code in (CHANGE_APPLIED, CHANGE_DUPLICATE)
                        else f"code={code}"
                    )
                else:
                    assert state is not None and state.value is not None
                    pxat = (
                        state.pxat_ms
                        if state.pxat_ms and state.pxat_ms > now_ms()
                        else None
                    )
                    change = Change(
                        field=field_name,
                        action="set",
                        value=state.value,
                        pxat_ms=pxat,
                        change_id=cid,
                    )
                    code, current = dst.apply_replica(self.keys, change, sver)
                    if code == CHANGE_STALE:
                        report.stale_skips += 1
                        decision = "stale-skip"
                    else:
                        report.applied += 1
                        decision = "copy" if code == CHANGE_APPLIED else "duplicate"
                report.decisions.append(
                    {
                        "field": field_name,
                        "ver": sver,
                        "target_ver": tver,
                        "decision": decision,
                    }
                )
            except RedisError as exc:
                report.errors.append(f"{field_name}: {exc!r}")
                report.decisions.append(
                    {"field": field_name, "decision": "error", "error": repr(exc)}
                )
        return report

    def reconcile_both(self) -> tuple[ReconcileReport, ReconcileReport]:
        return self.reconcile("old", "new"), self.reconcile("new", "old")

    def reconciliation_table(self, fields: Iterable[str]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for field_name in fields:
            row: dict[str, Any] = {"field": field_name}
            for side in SIDES:
                try:
                    row[side] = self.eps[side].field_row(self.keys, field_name)
                except RedisError as exc:
                    row[side] = {"error": repr(exc)}
            rows.append(row)
        return rows

    def wait_converged(
        self, fields: Iterable[str], *, timeout_s: float = 10.0, poll_s: float = 0.05
    ) -> bool:
        """Wait until both sides agree on existence, deadline and version."""
        wanted = list(fields)
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            table = self.reconciliation_table(wanted)
            if all(_rows_agree(row) for row in table):
                return True
            time.sleep(poll_s)
        return all(_rows_agree(row) for row in self.reconciliation_table(wanted))


def _rows_agree(row: dict[str, Any]) -> bool:
    old = row.get("old") or {}
    new = row.get("new") or {}
    if "error" in old or "error" in new:
        return False
    return (
        old.get("exists") == new.get("exists")
        and old.get("pxat_ms") == new.get("pxat_ms")
        and old.get("meta_version") == new.get("meta_version")
    )


# Attach a ``to_dict`` helper to ReconcileReport without a dataclass field.
def _report_to_dict(self: ReconcileReport) -> dict[str, Any]:
    return {
        "source": self.source,
        "target": self.target,
        "checked": self.checked,
        "aligned": self.aligned,
        "applied": self.applied,
        "tombstones": self.tombstones,
        "stale_skips": self.stale_skips,
        "errors": self.errors,
    }


ReconcileReport.to_dict = _report_to_dict  # type: ignore[attr-defined]


def merge_latency_percentiles(peer_snapshots: list[dict[str, Any]], q: float) -> float:
    """Merge per-peer raw samples and compute a percentile in milliseconds."""
    values: list[float] = []
    for snap in peer_snapshots:
        values.extend(snap.get("samples_ms", []))
    values.sort()
    return WriteStats.percentile(values, q)


def overall_stats(peer_snapshots: list[dict[str, Any]]) -> dict[str, Any]:
    accepted = sum(s.get("accepted", 0) for s in peer_snapshots)
    failures = sum(s.get("failures", 0) for s in peer_snapshots)
    return {
        "peers": len(peer_snapshots),
        "accepted": accepted,
        "failures": failures,
        "fanout_lag": sum(s.get("fanout_lag", 0) for s in peer_snapshots),
        "fenced_redirects": sum(s.get("fenced_redirects", 0) for s in peer_snapshots),
        "p50_ms": round(merge_latency_percentiles(peer_snapshots, 0.50), 4),
        "p95_ms": round(merge_latency_percentiles(peer_snapshots, 0.95), 4),
        "p99_ms": round(merge_latency_percentiles(peer_snapshots, 0.99), 4),
        "max_ms": round(
            max((s.get("max_ms", 0.0) for s in peer_snapshots), default=0.0), 4
        ),
    }


def memory_gate(
    ep: Endpoint, keys: Keys, tag: str, field_count: int = 10_000
) -> dict[str, Any]:
    """Measure the extra per-field cutover metadata footprint.

    The data hash is the business payload that exists regardless of the
    cutover; the version metadata hash is the added structure.  Idempotency
    and control keys are bounded and transient, so the gate is the metadata
    hash size normalized to 10,000 fields.
    """
    data_key = keys.mem_data(tag)
    meta_key = keys.mem_meta(tag)
    meta_bytes = ep.memory_usage(meta_key) or 0
    data_bytes = ep.memory_usage(data_key) or 0
    mib_per_10k = meta_bytes / (1024 * 1024) * (10_000 / field_count)
    return {
        "side": ep.side,
        "fields": field_count,
        "meta_bytes": meta_bytes,
        "data_bytes": data_bytes,
        "meta_mib_per_10k": round(mib_per_10k, 3),
        "gate_mib_per_10k": 8.0,
        "pass": mib_per_10k <= 8.0,
    }


def wait_for_redis(endpoints: Iterable[Endpoint], timeout_s: float = 30.0) -> None:
    deadline = time.monotonic() + timeout_s
    last: Optional[BaseException] = None
    while time.monotonic() < deadline:
        try:
            for ep in endpoints:
                ep.ping()
            return
        except RedisError as exc:  # pragma: no cover - fixture startup race
            last = exc
            time.sleep(0.25)
    raise CutoverError(f"Redis endpoints not ready: {last!r}")


def compact_rate_sleep(rate_per_second: float, last_start: float, count: int) -> float:
    """Sleep to keep a steady per-peer operation rate; return monotonic now."""
    if rate_per_second <= 0:
        return time.perf_counter()
    target = last_start + count / rate_per_second
    remaining = target - time.perf_counter()
    if remaining > 0:
        time.sleep(remaining)
    return time.perf_counter()
