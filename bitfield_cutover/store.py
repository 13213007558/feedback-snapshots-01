"""Redis access layer: atomic idempotent BITFIELD applier, control plane and
ordered log replay for the two independent ends (``old`` and ``new``).

The applier is one Lua script so that dedup check, BITFIELD application,
receipt storage and acceptance-log append are a single atomic Redis step.
Concurrent resends of the same ``req_id`` therefore apply the operation batch
exactly once and every caller receives the canonical stored receipt.
"""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass
from typing import Any

from redis import Redis
from redis.exceptions import RedisError

from .protocol import BatchRequest

NAMESPACE = "bfc"

# Atomic apply + idempotency + receipt + acceptance log.
# ARGV: idem_key, log_key, fence_key ("" disables), req_id, device_key,
#       tokens_json, envelope_json, via ("native"|"replay")
APPLY_LUA = r"""
local idem_key = ARGV[1]
local log_key = ARGV[2]
local fence_key = ARGV[3]
local req_id = ARGV[4]
local device_key = ARGV[5]
local tokens = cjson.decode(ARGV[6])
local envelope = ARGV[7]
local via = ARGV[8]

local prior = redis.call('GET', idem_key)
if prior then
  return cjson.encode({status = 'duplicate', req_id = req_id,
                       receipt = cjson.decode(prior)})
end

if fence_key ~= '' then
  local fence = redis.call('GET', fence_key)
  if fence and fence ~= '' then
    return cjson.encode({status = 'fenced', req_id = req_id, generation = fence})
  end
end

local replies = redis.call('BITFIELD', device_key, unpack(tokens))
local reply = {}
for i = 1, #replies do
  local value = replies[i]
  if value == false then
    reply[i] = cjson.null
  else
    reply[i] = value
  end
end

local receipt = {req_id = req_id, reply = reply}
local receipt_json = cjson.encode(receipt)
redis.call('SET', idem_key, receipt_json)
redis.call('XADD', log_key, '*', 'req_id', req_id,
           'envelope', envelope, 'receipt', receipt_json, 'via', via)
return cjson.encode({status = 'applied', req_id = req_id, receipt = receipt})
"""


def _host_env(side: str) -> tuple[str, int]:
    host = os.environ.get(f"LAB_{side.upper()}_HOST")
    port = os.environ.get(f"LAB_{side.upper()}_PORT", "6379")
    if not host:
        url = os.environ.get(f"BITFIELD_CUTOVER_{side.upper()}_URL")
        if url:
            return url, 0
        raise RuntimeError(
            f"missing LAB_{side.upper()}_HOST/PORT (or BITFIELD_CUTOVER_{side.upper()}_URL)"
        )
    return host, int(port)


class Endpoint:
    """One independent Redis instance (the ``old`` or ``new`` end)."""

    def __init__(self, side: str, experiment: str, url: str | None = None):
        self.side = side
        self.experiment = experiment
        if url:
            self.client = Redis.from_url(
                url, socket_timeout=15, socket_connect_timeout=8, decode_responses=False
            )
        else:
            host, port = _host_env(side)
            self.client = Redis(
                host=host,
                port=port,
                socket_timeout=15,
                socket_connect_timeout=8,
                decode_responses=False,
            )
        self._apply = self.client.register_script(APPLY_LUA)
        try:
            self.client.script_load(APPLY_LUA)
        except RedisError:
            # EVALSHA falls back to EVAL on the first direct apply.
            pass

    def k(self, *parts: str) -> str:
        return f"{NAMESPACE}:{self.experiment}:" + ":".join(parts)

    @property
    def idem_prefix(self) -> str:
        return self.k("idem")

    def idem_key(self, req_id: str) -> str:
        return self.k("idem", req_id)

    @property
    def log_key(self) -> str:
        return self.k("log")

    def fence_key(self) -> str:
        return self.k("fence", self.side)

    def ctl_key(self, name: str) -> str:
        return self.k("ctl", name)

    def ping(self) -> bool:
        return bool(self.client.ping())

    def server_version(self) -> str:
        return self.client.info("server").get(b"redis_version", b"?").decode()

    def flushdb(self) -> None:
        self.client.flushdb()

    # -- control plane -------------------------------------------------
    def ctl_get(self, name: str) -> str | None:
        value = self.client.get(self.ctl_key(name))
        return value.decode() if isinstance(value, bytes) else value

    def ctl_set(self, name: str, value: Any) -> None:
        if not isinstance(value, str):
            value = json.dumps(value, ensure_ascii=False, sort_keys=True)
        self.client.set(self.ctl_key(name), value)

    def ctl_hset(self, name: str, field: str, value: Any) -> None:
        if not isinstance(value, str):
            value = json.dumps(value, ensure_ascii=False, sort_keys=True)
        self.client.hset(self.ctl_key(name), field, value)

    def ctl_hgetall(self, name: str) -> dict[str, str]:
        raw = self.client.hgetall(self.ctl_key(name))
        return {
            key.decode() if isinstance(key, bytes) else key: val.decode()
            if isinstance(val, bytes)
            else val
            for key, val in raw.items()
        }

    def register_peer(self, peer: int) -> int:
        return self.client.sadd(self.ctl_key("members"), str(peer))

    def member_count(self) -> int:
        return int(self.client.scard(self.ctl_key("members")))

    # -- apply / ledger -------------------------------------------------
    def apply_envelope(
        self,
        envelope: BatchRequest,
        via: str = "native",
        use_fence: bool = True,
    ) -> dict[str, Any]:
        """Apply one canonical batch atomically and return the script result."""
        fence = self.fence_key() if use_fence else ""
        argv = [
            self.idem_key(envelope.req_id),
            self.log_key,
            fence,
            envelope.req_id,
            envelope.device_key(NAMESPACE, self.experiment),
            json.dumps(envelope.tokens()),
            envelope.to_json(),
            via,
        ]
        result = self._apply(args=argv)
        if isinstance(result, bytes):
            result = result.decode("utf-8")
        payload = json.loads(result)
        payload["endpoint"] = self.side
        return payload

    def stored_receipt(self, req_id: str) -> dict[str, Any] | None:
        raw = self.client.get(self.idem_key(req_id))
        return json.loads(raw) if raw else None

    def set_fence(self, generation: str) -> None:
        self.client.set(self.fence_key(), generation)

    def clear_fence(self) -> None:
        self.client.delete(self.fence_key())

    def get_fence(self) -> str | None:
        value = self.client.get(self.fence_key())
        return value.decode() if isinstance(value, bytes) else value

    def log_entries(self) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        for entry_id, fields in self.client.xrange(self.log_key, min="-", max="+"):

            def dec(key: bytes) -> str:
                value = fields.get(key, b"")
                return value.decode() if isinstance(value, bytes) else str(value)

            entries.append(
                {
                    "stream_id": entry_id.decode()
                    if isinstance(entry_id, bytes)
                    else entry_id,
                    "req_id": dec(b"req_id"),
                    "envelope": BatchRequest.from_json(dec(b"envelope")),
                    "receipt": json.loads(dec(b"receipt")),
                    "via": dec(b"via"),
                }
            )
        return entries

    def log_length(self) -> int:
        return int(self.client.xlen(self.log_key))

    # -- direct reads for verification ---------------------------------
    def bitfield_read(self, key: str, specs: list[tuple[str, int]]) -> list[int | None]:
        args: list[Any] = ["BITFIELD_RO", key]
        for fmt, offset in specs:
            args.extend(("GET", fmt, offset))
        result = self.client.execute_command(*args)
        return [None if item is None else int(item) for item in result]

    def raw_get(self, key: str) -> bytes:
        value = self.client.get(key)
        return value or b""

    def pipeline_apply(
        self,
        envelopes: list[BatchRequest],
        via: str = "replay",
        use_fence: bool = False,
    ) -> list[dict[str, Any]]:
        """Replay many envelopes in one pipelined round trip, in order.

        Each script call is individually atomic and idempotent; pipelining
        only batches transport.  Migration replay is controller traffic and
        bypasses the client-write fence (``use_fence=False``): a stale fence
        left on the target end by an earlier switch must not block ordered
        log replay.  Results are returned in envelope order.
        """
        if not envelopes:
            return []
        fence_arg = self.fence_key() if use_fence else ""
        outcomes: list[dict[str, Any]] = []
        chunk_size = 256
        for start in range(0, len(envelopes), chunk_size):
            chunk = envelopes[start : start + chunk_size]
            pipe = self.client.pipeline(transaction=False)
            for envelope in chunk:
                argv = [
                    self.idem_key(envelope.req_id),
                    self.log_key,
                    fence_arg,
                    envelope.req_id,
                    envelope.device_key(NAMESPACE, self.experiment),
                    json.dumps(envelope.tokens()),
                    envelope.to_json(),
                    via,
                ]
                self._apply(args=argv, client=pipe)
            raw_results = pipe.execute()
            for raw in raw_results:
                if isinstance(raw, bytes):
                    raw = raw.decode("utf-8")
                payload = json.loads(raw)
                payload["endpoint"] = self.side
                outcomes.append(payload)
        return outcomes


@dataclass
class SubmitOutcome:
    status: str
    receipt: dict[str, Any]
    endpoint: str
    attempts: int
    rerouted: bool
    receipt_lost: bool


class PeerCounters:
    """Thread-safe per-peer counters shared by writer threads."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.requests = 0
        self.attempts = 0
        self.applied = 0
        self.duplicates = 0
        self.fenced = 0
        self.reroutes = 0
        self.receipt_losses = 0
        self.recovered_errors = 0
        self.failures = 0

    def add(self, **kwargs: int) -> None:
        with self.lock:
            for key, value in kwargs.items():
                setattr(self, key, getattr(self, key) + value)

    def snapshot(self) -> dict[str, int]:
        with self.lock:
            return {
                key: getattr(self, key)
                for key in (
                    "requests",
                    "attempts",
                    "applied",
                    "duplicates",
                    "fenced",
                    "reroutes",
                    "receipt_losses",
                    "recovered_errors",
                    "failures",
                )
            }


class Router:
    """Thread-local routing with server-authoritative fence handling.

    The control pointer (``ctl:active`` on the shared old end) is cached for
    a few tens of milliseconds.  A stale pointer is harmless: the applier
    script checks the end's fence inside the atomic apply and returns
    ``fenced``, after which the same canonical envelope is retried on the
    other end behind the switch gate.
    """

    def __init__(
        self,
        old: Endpoint,
        new: Endpoint,
        control: Endpoint,
        counters: PeerCounters,
        fault_rate: float = 0.0,
        seed: str = "",
    ):
        self.ends = {"old": old, "new": new}
        self.control = control
        self.counters = counters
        self.fault_rate = fault_rate
        self.seed = seed
        self._active = "old"
        self._control_cache_at = 0.0
        self._control_ttl = 0.05
        self._gate_lock = threading.Lock()

    def _read_active(self, force: bool = False) -> str:
        now = time.monotonic()
        if force or now - self._control_cache_at > self._control_ttl:
            try:
                value = self.control.ctl_get("active")
                if value in ("old", "new"):
                    self._active = value
            except RedisError:
                pass
            self._control_cache_at = now
        return self._active

    def _fault_lost(self, req_id: str) -> bool:
        if self.fault_rate <= 0:
            return False
        import hashlib

        digest = hashlib.sha256(f"{self.seed}:{req_id}".encode()).digest()[0]
        return digest / 256.0 < self.fault_rate

    def _wait_gate(self, target: str, timeout: float = 120.0) -> None:
        """Block until the controller publishes the target as active."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                value = self.control.ctl_get("active")
                if value == target:
                    self._active = target
                    self._control_cache_at = time.monotonic()
                    return
            except RedisError:
                pass
            time.sleep(0.02)
        raise RuntimeError(f"switch gate for {target} did not open in {timeout}s")

    def submit(self, envelope: BatchRequest) -> SubmitOutcome:
        active = self._read_active()
        attempts = 0
        rerouted = False
        receipt_lost = False
        last_error: Exception | None = None

        while attempts < 10:
            attempts += 1
            endpoint = self.ends[active]
            self.counters.add(attempts=1)
            try:
                result = endpoint.apply_envelope(envelope)
            except (RedisError, OSError) as exc:  # ambiguous transport outcome
                last_error = exc
                self.counters.add(recovered_errors=1)
                time.sleep(min(0.05 * attempts, 0.5))
                # Retry the same end first: the req_id dedup makes an
                # already-committed apply return its canonical receipt.
                continue

            status = result.get("status")
            if status in ("applied", "duplicate"):
                if status == "applied":
                    self.counters.add(applied=1)
                else:
                    self.counters.add(duplicates=1)
                self.counters.add(requests=1)
                # Deterministic client-side simulation of a lost batch receipt
                # after the server committed; the retry below is a resend.
                if (
                    status == "applied"
                    and self._fault_lost(envelope.req_id)
                    and not receipt_lost
                ):
                    receipt_lost = True
                    self.counters.add(receipt_losses=1)
                    time.sleep(0.002)
                    continue
                return SubmitOutcome(
                    status=status,
                    receipt=result["receipt"],
                    endpoint=active,
                    attempts=attempts,
                    rerouted=rerouted,
                    receipt_lost=receipt_lost,
                )

            if status == "fenced":
                self.counters.add(fenced=1)
                other = "new" if active == "old" else "old"
                if not rerouted:
                    self.counters.add(reroutes=1)
                rerouted = True
                # Wait for the controller's ordered drain + barrier, then
                # write the rejected envelope to the newly authoritative end.
                self._wait_gate(other)
                active = other
                self._active = other
                continue

            raise RuntimeError(f"unexpected applier result: {result!r}")

        self.counters.add(failures=1)
        raise RuntimeError(
            f"submit {envelope.req_id} failed after {attempts} attempts: {last_error!r}"
        )


def drain_replay(
    source: Endpoint, target: Endpoint, phase_label: str = ""
) -> dict[str, int]:
    """Replay every source log entry onto target in stream order.

    Idempotent: entries whose req_id already has a receipt on target return
    ``duplicate`` and are not applied again.  Uses pipelining for throughput.
    """
    entries = source.log_entries()
    envelopes = [entry["envelope"] for entry in entries]
    outcomes = target.pipeline_apply(envelopes, via="replay") if envelopes else []
    applied = sum(1 for item in outcomes if item.get("status") == "applied")
    duplicate = sum(1 for item in outcomes if item.get("status") == "duplicate")
    fenced = sum(1 for item in outcomes if item.get("status") == "fenced")
    return {
        "source": source.side,
        "target": target.side,
        "entries": len(entries),
        "applied": applied,
        "duplicate": duplicate,
        "fenced": fenced,
        "phase": phase_label,
    }
