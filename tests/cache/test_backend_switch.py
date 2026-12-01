"""Acceptance tests for capability-checked, generation-fenced backend
switching on a long-running :class:`dogpile.cache.CacheRegion`.

The scenarios exercised here mirror the switch contract:

* two call-recording in-memory backends (the old serving backend and the
  candidate new backend);
* two proxy combinations - a two-layer chain that forwards the optional
  whole-cache ``clear`` capability, and a single standard-surface proxy
  that masks the backend's extra ``clear`` method;
* the old backend has already entered (and is blocked inside) one request
  when each switch arrangement is driven;
* three switch outcomes are arranged: the new backend passes the check,
  the preflight rejects the candidate, and a successful first check is
  overtaken by a later valid configuration;
* the final proxy's real capabilities, the landing point of every call
  and the status reports are asserted, including that stale or wrong
  check results never let a reader observe a half-assembled config.

The plain :meth:`CacheRegion.configure` initialization path (without any
preflight) remains covered as well.
"""

from __future__ import annotations

from dataclasses import dataclass
import threading
from typing import Any

import pytest

from dogpile.cache import CacheRegion
from dogpile.cache import exception
from dogpile.cache import register_backend
from dogpile.cache.api import CachedValue
from dogpile.cache.api import NO_VALUE
from dogpile.cache.backends.memory import MemoryBackend
from dogpile.cache.proxy import probe_chain_capabilities
from dogpile.cache.proxy import ProxyBackend
from dogpile.cache.region import SWITCH_COMMITTED
from dogpile.cache.region import SWITCH_REJECTED
from dogpile.cache.region import SWITCH_SUPERSEDED
from dogpile.cache.region import value_version


# ---------------------------------------------------------------------------
# Call recording infrastructure
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CallRecord:
    seq: int
    actor: str
    method: str
    args: tuple[Any, ...]
    thread: int


class CallLog:
    """Thread-safe ordered log of backend/proxy calls."""

    def __init__(self, name: str):
        self.name = name
        self._records: list[CallRecord] = []
        self._lock = threading.Lock()
        self._seq = 0

    def record(self, actor: str, method: str, *args: Any) -> CallRecord:
        with self._lock:
            self._seq += 1
            record = CallRecord(
                self._seq, actor, method, tuple(args), threading.get_ident()
            )
            self._records.append(record)
            return record

    def records(
        self, actor: str | None = None, method: str | None = None
    ) -> list[CallRecord]:
        with self._lock:
            records = list(self._records)
        if actor is not None:
            records = [r for r in records if r.actor == actor]
        if method is not None:
            records = [r for r in records if r.method == method]
        return records

    def methods(self, actor: str) -> list[str]:
        return [r.method for r in self.records(actor=actor)]


class OneShotGate:
    """Blocks the first ``enter()`` call until ``release`` is set.

    Used to deterministically park an application request inside the old
    backend while a switch is prepared and decided.
    """

    def __init__(self, timeout: float = 10.0):
        self.entered = threading.Event()
        self.release = threading.Event()
        self.timeout = timeout
        self._armed = True
        self._lock = threading.Lock()

    def enter(self) -> None:
        with self._lock:
            if not self._armed:
                return
            self._armed = False
        self.entered.set()
        if not self.release.wait(timeout=self.timeout):
            raise RuntimeError("OneShotGate was not released in time")


class RecordingMemoryBackend(MemoryBackend):
    """In-memory backend that records every operation and optionally
    blocks its first ``get`` through a :class:`OneShotGate`."""

    def __init__(self, arguments: dict[str, Any]):
        super().__init__(arguments or {})
        self.log: CallLog = arguments["log"]
        self.actor: str = arguments.get("actor", "recording-backend")
        self.gate: OneShotGate | None = arguments.get("gate")

    def _record(self, method: str, *args: Any) -> None:
        self.log.record(self.actor, method, *args)

    def get(self, key: Any) -> Any:
        self._record("get", key)
        if self.gate is not None:
            self.gate.enter()
        return super().get(key)

    def get_multi(self, keys: Any) -> list[Any]:
        self._record("get_multi", list(keys))
        return super().get_multi(keys)

    def set(self, key: Any, value: Any) -> None:
        self._record("set", key)
        return super().set(key, value)

    def set_multi(self, mapping: Any) -> None:
        self._record("set_multi", dict(mapping))
        return super().set_multi(mapping)

    def delete(self, key: Any) -> None:
        self._record("delete", key)
        return super().delete(key)

    def delete_multi(self, keys: Any) -> None:
        self._record("delete_multi", list(keys))
        return super().delete_multi(keys)

    def clear(self) -> None:
        # Explicit whole-cache clear semantics beyond the standard
        # CacheBackend surface.
        self._record("clear")
        self._cache.clear()


register_backend("test.switch.recording", __name__, "RecordingMemoryBackend")
register_backend("test.switch.broken", __name__, "BrokenBackend")


class BrokenBackend(MemoryBackend):
    """Backend whose installation always fails."""

    def __init__(self, arguments: Any) -> None:
        raise RuntimeError("backend install boom")


# ---------------------------------------------------------------------------
# Two proxy combinations
# ---------------------------------------------------------------------------


class RecordingProxy(ProxyBackend):
    """Logs the standard delegated backend surface.

    ProxyBackend forwards only explicitly implemented methods, so this
    proxy does NOT expose the concrete backend's extra ``clear()``
    capability: wrapping a clear-capable backend with this combination
    masks that capability from readers.
    """

    def __init__(self, log: CallLog, actor: str):
        super().__init__()
        self.log = log
        self.actor = actor

    def _record(self, method: str, key: Any = None) -> None:
        self.log.record(self.actor, method, key)

    def get(self, key: Any) -> Any:
        self._record("get", key)
        return self.proxied.get(key)

    def set(self, key: Any, value: Any) -> None:
        self._record("set", key)
        self.proxied.set(key, value)

    def delete(self, key: Any) -> None:
        self._record("delete", key)
        self.proxied.delete(key)

    def get_multi(self, keys: Any) -> list[Any]:
        self._record("get_multi", list(keys))
        return self.proxied.get_multi(keys)

    def set_multi(self, mapping: Any) -> None:
        self._record("set_multi", dict(mapping))
        self.proxied.set_multi(mapping)

    def delete_multi(self, keys: Any) -> None:
        self._record("delete_multi", list(keys))
        self.proxied.delete_multi(keys)

    def get_mutex(self, key: Any) -> Any:
        self._record("get_mutex", key)
        return self.proxied.get_mutex(key)

    def get_serialized(self, key: Any) -> Any:
        self._record("get_serialized", key)
        return self.proxied.get_serialized(key)

    def get_serialized_multi(self, keys: Any) -> list[Any]:
        self._record("get_serialized_multi", list(keys))
        return self.proxied.get_serialized_multi(keys)

    def set_serialized(self, key: Any, value: bytes) -> None:
        self._record("set_serialized", key)
        self.proxied.set_serialized(key, value)

    def set_serialized_multi(self, mapping: Any) -> None:
        self._record("set_serialized_multi", dict(mapping))
        self.proxied.set_serialized_multi(mapping)


class ClearForwardingProxy(RecordingProxy):
    """A recording proxy that explicitly forwards the optional ``clear``
    capability, so the capability survives the proxy chain."""

    def clear(self) -> None:
        self._record("clear")
        self.proxied.clear()


def capable_combo(log: CallLog, tag: str) -> list[ProxyBackend]:
    """Combination 1: a two-layer chain that preserves ``clear``.

    The wrap list is outermost-first (the convention used by
    ``CacheRegion.configure``): the outer clear-forwarding proxy wraps
    the inner clear-forwarding proxy, which wraps the recording backend.
    """

    return [
        ClearForwardingProxy(log, f"{tag}-clear-outer"),
        ClearForwardingProxy(log, f"{tag}-clear-inner"),
    ]


def masking_combo(log: CallLog, tag: str) -> list[ProxyBackend]:
    """Combination 2: one standard-surface recording proxy.

    The concrete backend implements ``clear`` but the assembled chain does
    not expose it, which is the proxy-induced capability change the
    preflight must catch.
    """

    return [RecordingProxy(log, f"{tag}-std-proxy")]


# ---------------------------------------------------------------------------
# World assembly and the in-flight old request helper
# ---------------------------------------------------------------------------


@dataclass
class SwitchWorld:
    region: CacheRegion
    old_log: CallLog
    new_log: CallLog
    old_backend: RecordingMemoryBackend
    new_backend: RecordingMemoryBackend
    old_gate: OneShotGate
    old_outer: ProxyBackend

    def seed_old_value(
        self, key: str = "warm", value: str = "old-value"
    ) -> None:
        self.region.set(key, value)


class BlockedReader:
    def __init__(
        self,
        thread: threading.Thread,
        result: dict[str, Any],
        errors: list[BaseException],
    ):
        self.thread = thread
        self.result = result
        self.errors = errors

    def finish(self, gate: OneShotGate) -> Any:
        gate.release.set()
        self.thread.join(timeout=10)
        assert not self.thread.is_alive(), "old reader thread hung"
        assert not self.errors, f"old reader raised: {self.errors!r}"
        return self.result.get("value")


def build_world() -> SwitchWorld:
    old_log = CallLog("old")
    new_log = CallLog("new")
    old_gate = OneShotGate()
    old_backend = RecordingMemoryBackend(
        {"log": old_log, "actor": "old-backend", "gate": old_gate}
    )
    new_backend = RecordingMemoryBackend(
        {"log": new_log, "actor": "new-backend"}
    )

    region = CacheRegion(name="backend-switch-acceptance")
    old_wrap = capable_combo(old_log, "old")
    region.configure(
        old_backend,
        wrap=old_wrap,
        label="old-serving",
    )
    old_outer = region.backend

    return SwitchWorld(
        region=region,
        old_log=old_log,
        new_log=new_log,
        old_backend=old_backend,
        new_backend=new_backend,
        old_gate=old_gate,
        old_outer=old_outer,
    )


def start_old_reader(world: SwitchWorld, key: str = "warm") -> BlockedReader:
    """Start a ``region.get`` that parks inside the old backend's get."""

    result: dict[str, Any] = {}
    errors: list[BaseException] = []

    def read_old() -> None:
        try:
            result["value"] = world.region.get(key)
        except BaseException as exc:  # captured for the test to assert
            errors.append(exc)

    thread = threading.Thread(target=read_old, name="old-request-reader")
    thread.daemon = True
    thread.start()
    assert world.old_gate.entered.wait(
        timeout=5
    ), "the old backend never started processing the in-flight request"
    return BlockedReader(thread, result, errors)


def wait_for_event(event: threading.Event, label: str) -> None:
    assert event.wait(timeout=5), f"timed out waiting for {label}"


# ---------------------------------------------------------------------------
# Scenario 1: new backend passes the capability check -> committed
# ---------------------------------------------------------------------------


def test_switch_commits_when_capability_check_passes():
    world = build_world()
    world.seed_old_value()
    reader = start_old_reader(world)

    preflight_chains: list[Any] = []

    def preflight(chain: ProxyBackend) -> bool:
        # Active capability probe through the exact assembled chain.
        preflight_chains.append(chain)
        assert callable(getattr(chain, "clear", None))
        chain.set(
            "__preflight_probe__",
            CachedValue("ping", {"ct": 0.0, "v": value_version}),
        )
        assert chain.get("__preflight_probe__") is not NO_VALUE
        return True

    report = world.region.switch_backend(
        world.new_backend,
        wrap=capable_combo(world.new_log, "new-capable"),
        required_capabilities=("clear",),
        preflight=preflight,
        label="new-capable",
    )

    # The switch is committed and the report names the serving chain.
    assert report.status == SWITCH_COMMITTED
    assert report.committed is True
    assert report.accepted is True
    assert report.reason is None
    assert report.generation == report.serving_generation
    assert len(preflight_chains) == 1
    assert preflight_chains[0] is report.candidate_backend
    assert report.serving_backend is world.region.backend
    assert report.serving_actual_backend is world.new_backend
    assert isinstance(report.serving_backend, ClearForwardingProxy)
    assert report.capabilities == {"clear": True}
    assert report.underlying_capabilities == {"clear": True}

    # The preflight's active probe landed on the candidate backend.
    probe_sets = world.new_log.records(actor="new-backend", method="set")
    assert any(r.args[0] == "__preflight_probe__" for r in probe_sets)

    # The request that was already in flight on the old backend completes
    # with the old value and its call is attributed to the old reader thread.
    assert reader.finish(world.old_gate) == "old-value"
    old_gets = world.old_log.records(actor="old-backend", method="get")
    assert len(old_gets) == 1
    assert old_gets[0].args[0] == "warm"
    assert old_gets[0].thread == reader.thread.ident

    # New application traffic lands on the new backend through the final
    # two-layer proxy chain.
    world.region.set("after-switch", "new-value")
    assert world.region.get("after-switch") == "new-value"
    assert world.region.actual_backend is world.new_backend

    # The final proxy really exposes clear and the call traverses both
    # proxy layers down to the new recording backend.
    world.region.clear()
    assert world.new_backend._cache == {}
    clear_actors = [r.actor for r in world.new_log.records(method="clear")]
    assert "new-capable-clear-outer" in clear_actors
    assert "new-capable-clear-inner" in clear_actors
    assert "new-backend" in [
        r.actor for r in world.new_log.records(method="clear")
    ]

    # The old backend only saw the seed write and the in-flight read; no
    # post-switch traffic reached it.
    old_backend_methods = world.old_log.methods("old-backend")
    assert old_backend_methods == ["set", "get"]

    # Status report agrees with the report and points at the new generation.
    status = world.region.backend_switch_status
    assert status.generation == report.generation
    assert status.configured is True
    assert status.backend is report.serving_backend
    assert status.actual_backend is world.new_backend
    assert status.label == "new-capable"
    assert status.capabilities["clear"] is True
    assert status.last_report is report
    assert tuple(r.status for r in status.reports) == (SWITCH_COMMITTED,)


# ---------------------------------------------------------------------------
# Scenario 2: preflight fails because the proxy masks clear -> rejected
# ---------------------------------------------------------------------------


def test_switch_rejected_when_proxy_hides_required_capability():
    world = build_world()
    world.seed_old_value()
    reader = start_old_reader(world)

    report = world.region.switch_backend(
        world.new_backend,
        wrap=masking_combo(world.new_log, "new-masked"),
        required_capabilities=("clear",),
        label="new-masked",
    )

    assert report.status == SWITCH_REJECTED
    assert report.committed is False
    assert "clear" in (report.reason or "")
    # The check inspected the outermost chain readers would use: clear is
    # absent there even though the concrete new backend implements it.
    assert report.capabilities == {"clear": False}
    assert report.underlying_capabilities == {"clear": True}
    assert report.candidate_backend is not None
    assert not callable(getattr(report.candidate_backend, "clear", None))

    # The old chain remains the serving configuration in every report.
    assert report.serving_generation == 1
    assert report.serving_backend is world.old_outer
    assert report.serving_actual_backend is world.old_backend
    assert world.region.backend is world.old_outer
    assert world.region.actual_backend is world.old_backend

    # The parked old request still completes against the old backend.
    assert reader.finish(world.old_gate) == "old-value"
    old_gets = world.old_log.records(actor="old-backend", method="get")
    assert len(old_gets) == 1
    assert old_gets[0].thread == reader.thread.ident

    # The rejected candidate never received any call: the attribute probe
    # is getattr-only and the masking proxies were never published.
    assert world.new_log.records(actor="new-backend") == []
    assert world.new_log.records(actor="new-masked-std-proxy") == []

    # Application traffic continues to land on the old backend.
    world.region.set("after-reject", "still-old")
    assert world.region.get("after-reject") == "still-old"
    assert any(
        r.method == "set" and r.args[0] == "after-reject"
        for r in world.old_log.records(actor="old-backend")
    )

    # The old (capable) chain still provides explicit clear semantics.
    world.region.clear()
    assert world.old_backend._cache == {}

    status = world.region.backend_switch_status
    assert status.generation == 1
    assert status.backend is world.old_outer
    assert status.actual_backend is world.old_backend
    assert status.capabilities["clear"] is True
    assert status.last_report is report
    assert tuple(r.status for r in status.reports) == (SWITCH_REJECTED,)


def test_region_clear_raises_when_chain_masks_capability():
    log = CallLog("masked-world")
    backend = RecordingMemoryBackend({"log": log, "actor": "bare-backend"})
    region = CacheRegion()
    region.configure(backend, wrap=[RecordingProxy(log, "masking-proxy")])

    with pytest.raises(exception.BackendCapabilityMissing):
        region.clear()

    # The capability probe helper tells the same story at chain level.
    exposed, underlying, chain = probe_chain_capabilities(
        region.backend, ("clear", "get")
    )
    assert exposed == {"clear": False, "get": True}
    assert underlying == {"clear": True, "get": True}
    assert chain[0] is region.backend
    assert chain[-1] is backend


# ---------------------------------------------------------------------------
# Scenario 3: first check succeeds but a later valid config wins -> stale
# result must not install
# ---------------------------------------------------------------------------


def test_stale_successful_check_is_superseded_by_later_config():
    world = build_world()
    world.seed_old_value()
    reader = start_old_reader(world)

    first_check_entered = threading.Event()
    release_first_check = threading.Event()
    first_report_box: list[Any] = []
    first_errors: list[BaseException] = []

    def slow_successful_preflight(chain: ProxyBackend) -> bool:
        # Simulate a slow capability/connectivity check that ultimately
        # succeeds.  The candidate chain here is the masking combination;
        # the check itself is the application's custom probe.
        first_check_entered.set()
        wait_for_event(release_first_check, "first preflight release")
        return True

    def run_first_switch() -> None:
        try:
            first_report_box.append(
                world.region.switch_backend(
                    world.new_backend,
                    wrap=masking_combo(world.new_log, "stale-mask"),
                    required_capabilities=(),
                    preflight=slow_successful_preflight,
                    label="stale-attempt",
                )
            )
        except BaseException as exc:  # captured, thread must not die silently
            first_errors.append(exc)

    first_thread = threading.Thread(
        target=run_first_switch, name="stale-switch-attempt"
    )
    first_thread.daemon = True
    first_thread.start()
    wait_for_event(first_check_entered, "first preflight entered")

    # A later, fully valid configuration update is issued and completes
    # while the first attempt's check is still in flight.
    later_report = world.region.switch_backend(
        world.new_backend,
        wrap=capable_combo(world.new_log, "latest-capable"),
        required_capabilities=("clear",),
        label="latest-valid",
    )
    assert later_report.status == SWITCH_COMMITTED
    latest_chain = world.region.backend
    assert later_report.serving_backend is latest_chain
    assert isinstance(latest_chain, ClearForwardingProxy)

    # Readers observing the region during the overlap only ever touch the
    # later (committed) chain: the stale candidate is still unpublished.
    observed: list[Any] = []

    def window_reader() -> None:
        for _ in range(5):
            observed.append(world.region.get("race-key"))

    window_thread = threading.Thread(
        target=window_reader, name="window-reader"
    )
    window_thread.start()
    window_thread.join(timeout=10)
    assert not window_thread.is_alive()
    assert observed == [NO_VALUE] * 5
    window_gets = world.new_log.records(actor="new-backend", method="get")
    assert len(window_gets) >= 5
    # The stale masking chain has not served a single call.
    assert world.new_log.records(actor="stale-mask-std-proxy") == []

    # Now let the stale attempt's successful check return and reach commit.
    release_first_check.set()
    first_thread.join(timeout=10)
    assert not first_thread.is_alive(), "stale switch thread hung"
    assert not first_errors, f"stale switch raised: {first_errors!r}"
    assert len(first_report_box) == 1
    first_report = first_report_box[0]

    assert first_report.status == SWITCH_SUPERSEDED
    assert first_report.committed is False
    assert "superseded" in (first_report.reason or "")
    assert first_report.generation < later_report.generation
    assert first_report.generation == later_report.generation - 1

    # The stale successful result did not overwrite the later config:
    # the final serving chain is exactly the later report's chain.
    assert world.region.backend is latest_chain
    assert world.region.actual_backend is world.new_backend
    assert first_report.serving_backend is latest_chain
    assert first_report.serving_generation == later_report.generation

    # The original old request still lands on the old backend.
    assert reader.finish(world.old_gate) == "old-value"
    old_gets = world.old_log.records(actor="old-backend", method="get")
    assert len(old_gets) == 1
    assert old_gets[0].thread == reader.thread.ident

    # Final traffic and clear go through the later capable chain only.
    world.region.set("final-key", "final-value")
    assert world.region.get("final-key") == "final-value"
    world.region.clear()
    clear_actors = [r.actor for r in world.new_log.records(method="clear")]
    assert "latest-capable-clear-outer" in clear_actors
    assert "latest-capable-clear-inner" in clear_actors
    assert "stale-mask-std-proxy" not in [
        r.actor for r in world.new_log.records()
    ]

    # Status report makes the final serving backend unambiguous even
    # though the most recent attempt record is the superseded one.
    status = world.region.backend_switch_status
    assert status.generation == later_report.generation
    assert status.backend is latest_chain
    assert status.actual_backend is world.new_backend
    assert status.label == "latest-valid"
    assert status.capabilities["clear"] is True
    assert status.last_report is first_report
    assert [r.status for r in status.reports] == [
        SWITCH_COMMITTED,
        SWITCH_SUPERSEDED,
    ]


# ---------------------------------------------------------------------------
# Outcome: installation failure leaves the old backend serving
# ---------------------------------------------------------------------------


def test_switch_install_failure_reports_failed_and_keeps_old_backend():
    world = build_world()
    world.seed_old_value()
    reader = start_old_reader(world)

    report = world.region.switch_backend(
        "test.switch.broken", label="broken-install"
    )

    assert report.status == "failed"
    assert report.candidate_backend is None
    assert isinstance(report.error, RuntimeError)
    assert "backend install boom" in (report.reason or "")
    assert report.serving_actual_backend is world.old_backend
    assert world.region.actual_backend is world.old_backend
    assert world.region.backend is world.old_outer

    assert reader.finish(world.old_gate) == "old-value"

    world.region.set("after-failure", "old-serves")
    assert world.region.get("after-failure") == "old-serves"

    status = world.region.backend_switch_status
    assert status.generation == 1
    assert status.backend is world.old_outer
    assert status.last_report is report


def test_switch_bad_proxy_wrap_is_a_failed_report():
    world = build_world()

    report = world.region.switch_backend(
        world.new_backend, wrap=[object()], label="bad-wrap"
    )

    assert report.status == "failed"
    assert isinstance(report.error, TypeError)
    assert world.region.actual_backend is world.old_backend
    assert world.region.backend is world.old_outer


@pytest.mark.parametrize(
    "check",
    [
        pytest.param(lambda chain: False, id="returns-false"),
        pytest.param(
            lambda chain: (_ for _ in ()).throw(RuntimeError("probe down")),
            id="raises",
        ),
    ],
)
def test_failing_preflight_callable_rejects_and_keeps_old_backend(check):
    world = build_world()
    world.seed_old_value()
    reader = start_old_reader(world)

    report = world.region.switch_backend(
        world.new_backend,
        wrap=capable_combo(world.new_log, "bad-check"),
        required_capabilities=("clear",),
        preflight=check,
        label="bad-preflight",
    )

    assert report.status == SWITCH_REJECTED
    assert report.serving_backend is world.old_outer
    assert world.region.backend is world.old_outer
    assert world.region.actual_backend is world.old_backend
    assert world.new_log.records(actor="new-backend") == []

    assert reader.finish(world.old_gate) == "old-value"
    assert world.region.get("warm") == "old-value"
    assert world.region.backend_switch_status.last_report is report


# ---------------------------------------------------------------------------
# Ordinary initialization without preflight keeps working
# ---------------------------------------------------------------------------


def test_plain_configure_path_without_preflight_unchanged():
    region = CacheRegion()
    region.configure("dogpile.cache.memory")
    assert region.is_configured is True
    assert isinstance(region.backend, MemoryBackend)

    status = region.backend_switch_status
    assert status.configured is True
    assert status.generation == 1
    assert status.last_report is None
    assert status.reports == ()

    region.set("plain", "value")
    assert region.get("plain") == "value"

    # The classic replace flag still replaces directly and the status
    # snapshot follows the new concrete backend.
    replacement_log = CallLog("replacement")
    replacement = RecordingMemoryBackend(
        {"log": replacement_log, "actor": "replacement-backend"}
    )
    region.configure(
        replacement, replace_existing_backend=True, label="replaced"
    )
    assert region.actual_backend is replacement
    assert region.backend_switch_status.label == "replaced"
    assert region.get("plain") is NO_VALUE
    region.set("plain", "new-store")
    assert region.get("plain") == "new-store"
    assert replacement_log.methods("replacement-backend").count("set") >= 1


def test_registered_recording_backend_configures_via_plugin_name():
    log = CallLog("registered")
    region = CacheRegion()
    region.configure(
        "test.switch.recording",
        arguments={"log": log, "actor": "registered-backend"},
        label="via-plugin",
    )
    region.set("k", "v")
    assert region.get("k") == "v"
    assert log.records(actor="registered-backend", method="set")
    assert log.records(actor="registered-backend", method="get")
    assert region.backend_switch_status.label == "via-plugin"


# ---------------------------------------------------------------------------
# Concurrency sanity: overlapping committed switches always publish a
# complete chain and readers never hit a missing/half configuration.
# ---------------------------------------------------------------------------


def test_concurrent_readers_observe_complete_chains_during_switches():
    log_a = CallLog("concurrent-a")
    log_b = CallLog("concurrent-b")
    backend_a = RecordingMemoryBackend({"log": log_a, "actor": "backend-a"})
    backend_b = RecordingMemoryBackend({"log": log_b, "actor": "backend-b"})

    region = CacheRegion()
    region.configure(backend_a, label="base")

    stop = threading.Event()
    reader_errors: list[BaseException] = []

    def reader_loop() -> None:
        try:
            while not stop.is_set():
                region.get("race")
                status = region.backend_switch_status
                assert status.backend is not None
                assert status.actual_backend in (backend_a, backend_b)
                assert status.capabilities is not None
        except BaseException as exc:  # pragma: no cover - failure path
            reader_errors.append(exc)

    readers = [
        threading.Thread(target=reader_loop, name=f"reader-{i}", daemon=True)
        for i in range(4)
    ]
    for thread in readers:
        thread.start()

    for index in range(12):
        backend = backend_b if index % 2 else backend_a
        report = region.switch_backend(
            backend,
            wrap=capable_combo(
                backend_a.log if backend is backend_a else backend_b.log,
                f"concurrent-{index}",
            ),
            required_capabilities=("clear",),
            label=f"generation-{index}",
        )
        assert report.status == SWITCH_COMMITTED

    stop.set()
    for thread in readers:
        thread.join(timeout=10)
        assert not thread.is_alive()
    assert not reader_errors, reader_errors

    final_status = region.backend_switch_status
    assert final_status.actual_backend in (backend_a, backend_b)
    assert final_status.capabilities["clear"] is True
