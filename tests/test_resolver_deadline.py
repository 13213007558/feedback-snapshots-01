# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""Tests for the per-lookup total deadline budget.

A single logical :meth:`dns.resolver.Resolver.resolve` /
:meth:`dns.asyncresolver.Resolver.resolve` call may span several phases:
the initial query, retries across nameservers, a UDP-to-TCP (or other
transport) fallback after truncation, and CNAME alias continuation
queries.  All of those phases must draw time from one independent total
budget, and every transport request may only ask for the time that
remains.  The shared resolver itself must not hold per-lookup clock state,
so an unrelated concurrent query keeps its own full budget.

These tests use an in-memory recording nameserver (no sockets and no
network) together with a virtual clock.  The clock is patched onto the
standard ``time`` module, which is the same injection point used by the
repository's ``FakeTime`` helper; the recording double advances the clock
by the simulated duration of each phase.
"""

import asyncio
import contextlib
import time

import pytest

import dns.asyncresolver
import dns.exception
import dns.message
import dns.name
import dns.nameserver
import dns.rdataclass
import dns.rdatatype
import dns.resolver

CHAIN_EXAMPLE = dns.name.from_text("chain.example.")
TARGET_EXAMPLE = dns.name.from_text("target.example.")
PLAIN_EXAMPLE = dns.name.from_text("plain.example.")


class VirtualClock:
    """A millisecond-resolution virtual wall clock."""

    def __init__(self) -> None:
        self.milliseconds = 0

    def now(self) -> float:
        return self.milliseconds / 1000.0

    def advance_ms(self, milliseconds: int) -> None:
        self.milliseconds += int(milliseconds)


@contextlib.contextmanager
def virtual_clock(clock: VirtualClock):
    saved_time = time.time
    time.time = clock.now  # type: ignore[assignment]
    try:
        yield clock
    finally:
        time.time = saved_time  # type: ignore[assignment]


def a_response(query, owner: str, address: str) -> dns.message.QueryMessage:
    response = dns.message.make_response(query)
    rrset = response.get_rrset(
        response.answer,
        dns.name.from_text(owner),
        dns.rdataclass.IN,
        dns.rdatatype.A,
        create=True,
    )
    rrset.add(dns.rdata.from_text("IN", "A", address), 300)
    return response


def cname_response(query, owner: str, target: str) -> dns.message.QueryMessage:
    response = dns.message.make_response(query)
    rrset = response.get_rrset(
        response.answer,
        dns.name.from_text(owner),
        dns.rdataclass.IN,
        dns.rdatatype.CNAME,
        create=True,
    )
    rrset.add(dns.rdata.from_text("IN", "CNAME", target), 300)
    return response


class RecordingNameserver(dns.nameserver.Nameserver):
    """Nameserver double that records every transport request.

    ``handler`` is called with ``(call_record, request)`` and returns
    ``("message", response)`` or ``("error", exception)``.  It may be a
    coroutine function for the asynchronous entry point.
    """

    def __init__(self, clock: VirtualClock, handler) -> None:
        self.clock = clock
        self.handler = handler
        self.calls: list[dict] = []

    def kind(self) -> str:
        return "recording"

    def is_always_max_size(self) -> bool:
        return False

    def answer_nameserver(self) -> str:
        return "recording-nameserver"

    def answer_port(self) -> int:
        return 53

    def __str__(self) -> str:
        return "recording:ns@53"

    def _record(self, request, timeout: float, max_size: bool) -> dict:
        call = {
            "sent_at": self.clock.now(),
            "qname": request.question[0].name,
            "tcp": bool(max_size),
            "timeout": float(timeout),
        }
        self.calls.append(call)
        return call

    def query(
        self,
        request: dns.message.QueryMessage,
        timeout: float,
        source: str | None,
        source_port: int,
        max_size: bool,
        one_rr_per_rrset: bool = False,
        ignore_trailing: bool = False,
    ) -> dns.message.Message:
        call = self._record(request, timeout, max_size)
        outcome = self.handler(call, request)
        if asyncio.iscoroutine(outcome):  # pragma: no cover - misuse guard
            raise RuntimeError("async handler used with synchronous query")
        if outcome[0] == "error":
            raise outcome[1]
        return outcome[1]

    async def async_query(
        self,
        request: dns.message.QueryMessage,
        timeout: float,
        source: str | None,
        source_port: int,
        max_size: bool,
        backend,
        one_rr_per_rrset: bool = False,
        ignore_trailing: bool = False,
    ) -> dns.message.Message:
        call = self._record(request, timeout, max_size)
        outcome = self.handler(call, request)
        if asyncio.iscoroutine(outcome):
            outcome = await outcome
        if outcome[0] == "error":
            raise outcome[1]
        return outcome[1]


def make_async_resolver(nameserver: RecordingNameserver) -> dns.asyncresolver.Resolver:
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = [nameserver]
    # Keep the per-attempt cap out of the way so the recorded timeout is
    # exactly the remaining total budget in the scenarios below.
    resolver.timeout = 10.0
    return resolver


def make_sync_resolver(nameserver: RecordingNameserver) -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [nameserver]
    resolver.timeout = 10.0
    return resolver


def first_lookup_calls(calls: list[dict]) -> list[dict]:
    return [call for call in calls if call["qname"] != PLAIN_EXAMPLE]


def test_async_interleaved_tight_budget_fails_at_post_alias_transport():
    """The aliased lookup spends its last slice on the post-alias TCP retry.

    A second, unrelated plain query runs concurrently on the same resolver
    and succeeds with its own full budget.  The failed lookup raises a
    phase-explained deadline timeout and never schedules another transport.
    """

    async def scenario():
        clock = VirtualClock()
        plain_answered = asyncio.Event()

        async def handler(call, request):
            qname = call["qname"]
            if qname == CHAIN_EXAMPLE:
                # UDP query for the alias start: local CNAME-only answer.
                clock.advance_ms(100)
                return (
                    "message",
                    cname_response(request, "chain.example.", "target.example."),
                )
            if qname == TARGET_EXAMPLE and not call["tcp"]:
                # Alias continuation over UDP; simulate a long phase and
                # truncation, then interleave the unrelated plain query.
                clock.advance_ms(300)
                await plain_answered.wait()
                return ("error", dns.message.Truncated())
            if qname == TARGET_EXAMPLE and call["tcp"]:
                # Compatible TCP retry after the alias consumes the final
                # slice of the one-second budget and times out.
                clock.advance_ms(550)
                return ("error", dns.exception.Timeout("simulated timeout"))
            if qname == PLAIN_EXAMPLE:
                clock.advance_ms(50)
                plain_answered.set()
                return ("message", a_response(request, "plain.example.", "192.0.2.10"))
            raise AssertionError(f"unexpected query for {qname}")

        nameserver = RecordingNameserver(clock, handler)
        resolver = make_async_resolver(nameserver)

        with virtual_clock(clock):
            aliased = asyncio.create_task(
                resolver.resolve("chain.example", dns.rdatatype.A, lifetime=1.0)
            )
            plain = asyncio.create_task(
                resolver.resolve("plain.example", dns.rdatatype.A, lifetime=5.0)
            )
            aliased_result, plain_result = await asyncio.gather(
                aliased, plain, return_exceptions=True
            )

        # The unrelated query succeeds and keeps its independent budget.
        assert not isinstance(plain_result, BaseException)
        assert [rdata.address for rdata in plain_result] == ["192.0.2.10"]
        assert plain_result.qname == PLAIN_EXAMPLE

        # The aliased lookup fails with a phase-explained total deadline.
        assert isinstance(aliased_result, dns.resolver.ResolutionTimeout)
        assert isinstance(aliased_result, dns.resolver.LifetimeTimeout)
        assert isinstance(aliased_result, dns.exception.Timeout)
        assert aliased_result.phase == "recording TCP retry after truncation"
        assert aliased_result.qname == TARGET_EXAMPLE
        assert aliased_result.budget == pytest.approx(1.0)
        assert aliased_result.kwargs["timeout"] == pytest.approx(1.0)
        # Both post-alias phase failures are preserved in the trace.
        assert len(aliased_result.kwargs["errors"]) == 2
        assert isinstance(aliased_result.kwargs["errors"][1][3], dns.exception.Timeout)
        assert len(aliased_result.phase_trace) == 3

        calls = nameserver.calls
        aliased_calls = first_lookup_calls(calls)
        plain_calls = [call for call in calls if call["qname"] == PLAIN_EXAMPLE]

        # Exactly the three phases of the first lookup; no fourth transport
        # is scheduled after the total deadline expired.
        assert [(call["qname"], call["tcp"]) for call in aliased_calls] == [
            (CHAIN_EXAMPLE, False),
            (TARGET_EXAMPLE, False),
            (TARGET_EXAMPLE, True),
        ]
        assert len(aliased_calls) == 3

        # Reconcile actual send times with the transport budgets requested.
        assert [call["sent_at"] for call in aliased_calls] == [0.0, 0.1, 0.45]
        assert [call["timeout"] for call in aliased_calls] == pytest.approx(
            [1.0, 0.9, 0.55]
        )
        for call in aliased_calls:
            assert call["timeout"] <= 1.0 - call["sent_at"] + 1e-9

        # The plain query requested its own full five-second budget even
        # though the shared virtual clock had already advanced past 0.4s
        # and the aliased lookup only had 0.6s left.
        assert len(plain_calls) == 1
        assert plain_calls[0]["sent_at"] == pytest.approx(0.4)
        assert plain_calls[0]["timeout"] == pytest.approx(5.0)

    asyncio.run(scenario())


def test_async_budget_exactly_sufficient_completes_alias_chain():
    """A budget equal to the sum of all phase costs lets every step finish.

    The final post-alias compatible (TCP) transport returns the target A
    record exactly when the budget is consumed; the result is data, not a
    timeout.  Send times and requested budgets are reconciled step by
    step.
    """

    async def scenario():
        clock = VirtualClock()
        plain_answered = asyncio.Event()

        async def handler(call, request):
            qname = call["qname"]
            if qname == CHAIN_EXAMPLE:
                clock.advance_ms(100)
                return (
                    "message",
                    cname_response(request, "chain.example.", "target.example."),
                )
            if qname == TARGET_EXAMPLE and not call["tcp"]:
                clock.advance_ms(300)
                await plain_answered.wait()
                return ("error", dns.message.Truncated())
            if qname == TARGET_EXAMPLE and call["tcp"]:
                # 100 + 300 + 600 == 1000ms: the budget is exactly enough.
                clock.advance_ms(600)
                return (
                    "message",
                    a_response(request, "target.example.", "203.0.113.7"),
                )
            if qname == PLAIN_EXAMPLE:
                plain_answered.set()
                return ("message", a_response(request, "plain.example.", "192.0.2.11"))
            raise AssertionError(f"unexpected query for {qname}")

        nameserver = RecordingNameserver(clock, handler)
        resolver = make_async_resolver(nameserver)

        with virtual_clock(clock):
            aliased = asyncio.create_task(
                resolver.resolve("chain.example", dns.rdatatype.A, lifetime=1.0)
            )
            plain = asyncio.create_task(
                resolver.resolve("plain.example", dns.rdatatype.A, lifetime=3.0)
            )
            aliased_answer, plain_answer = await asyncio.gather(aliased, plain)

        assert [rdata.address for rdata in aliased_answer] == ["203.0.113.7"]
        assert aliased_answer.qname == TARGET_EXAMPLE
        assert aliased_answer.canonical_name == TARGET_EXAMPLE
        assert [rdata.address for rdata in plain_answer] == ["192.0.2.11"]

        aliased_calls = first_lookup_calls(nameserver.calls)
        assert [(call["qname"], call["tcp"]) for call in aliased_calls] == [
            (CHAIN_EXAMPLE, False),
            (TARGET_EXAMPLE, False),
            (TARGET_EXAMPLE, True),
        ]
        assert [call["sent_at"] for call in aliased_calls] == [0.0, 0.1, 0.4]
        assert [call["timeout"] for call in aliased_calls] == pytest.approx(
            [1.0, 0.9, 0.6]
        )
        # The final phase started with exactly its simulated cost left.
        assert aliased_calls[-1]["timeout"] == pytest.approx(
            1.0 - aliased_calls[-1]["sent_at"]
        )

    asyncio.run(scenario())


def test_expired_budget_before_first_phase_schedules_no_transport():
    """A lookup whose total budget is already gone issues no request."""

    async def scenario():
        clock = VirtualClock()

        async def handler(call, request):  # pragma: no cover - must not run
            return ("message", a_response(request, "x.example.", "192.0.2.1"))

        nameserver = RecordingNameserver(clock, handler)
        resolver = make_async_resolver(nameserver)
        with virtual_clock(clock):
            with pytest.raises(dns.resolver.ResolutionTimeout) as exc_info:
                await resolver.resolve("x.example", dns.rdatatype.A, lifetime=0.0)
        assert nameserver.calls == []
        assert exc_info.value.phase == "request"

    asyncio.run(scenario())


def test_sync_resolver_shares_budget_across_alias_and_transport_retry():
    """The synchronous entry point applies the same remaining-time rule."""
    clock = VirtualClock()

    def handler(call, request):
        qname = call["qname"]
        if qname == CHAIN_EXAMPLE:
            clock.advance_ms(100)
            return (
                "message",
                cname_response(request, "chain.example.", "target.example."),
            )
        if qname == TARGET_EXAMPLE and not call["tcp"]:
            clock.advance_ms(300)
            return ("error", dns.message.Truncated())
        if qname == TARGET_EXAMPLE and call["tcp"]:
            # 100 + 300 + 600 == 1000ms: the final compatible transport
            # consumes exactly the last slice and times out.
            clock.advance_ms(600)
            return ("error", dns.exception.Timeout("simulated timeout"))
        raise AssertionError(f"unexpected query for {qname}")

    nameserver = RecordingNameserver(clock, handler)
    resolver = make_sync_resolver(nameserver)

    with virtual_clock(clock):
        with pytest.raises(dns.resolver.ResolutionTimeout) as exc_info:
            resolver.resolve("chain.example", dns.rdatatype.A, lifetime=1.0)

    error = exc_info.value
    assert isinstance(error, dns.resolver.LifetimeTimeout)
    assert error.phase == "recording TCP retry after truncation"
    assert error.qname == TARGET_EXAMPLE
    assert len(nameserver.calls) == 3
    assert [(call["qname"], call["tcp"]) for call in nameserver.calls] == [
        (CHAIN_EXAMPLE, False),
        (TARGET_EXAMPLE, False),
        (TARGET_EXAMPLE, True),
    ]
    assert [call["sent_at"] for call in nameserver.calls] == [0.0, 0.1, 0.4]
    assert [call["timeout"] for call in nameserver.calls] == pytest.approx(
        [1.0, 0.9, 0.6]
    )


def test_sync_resolver_exact_budget_completes_alias_chain():
    """Synchronous exact-budget run returns the post-alias data."""
    clock = VirtualClock()

    def handler(call, request):
        qname = call["qname"]
        if qname == CHAIN_EXAMPLE:
            clock.advance_ms(100)
            return (
                "message",
                cname_response(request, "chain.example.", "target.example."),
            )
        if qname == TARGET_EXAMPLE and not call["tcp"]:
            clock.advance_ms(300)
            return ("error", dns.message.Truncated())
        if qname == TARGET_EXAMPLE and call["tcp"]:
            clock.advance_ms(600)
            return ("message", a_response(request, "target.example.", "203.0.113.8"))
        raise AssertionError(f"unexpected query for {qname}")

    nameserver = RecordingNameserver(clock, handler)
    resolver = make_sync_resolver(nameserver)

    with virtual_clock(clock):
        answer = resolver.resolve("chain.example", dns.rdatatype.A, lifetime=1.0)

    assert [rdata.address for rdata in answer] == ["203.0.113.8"]
    assert answer.qname == TARGET_EXAMPLE
    assert [call["timeout"] for call in nameserver.calls] == pytest.approx(
        [1.0, 0.9, 0.6]
    )
    assert len(nameserver.calls) == 3


def test_deadline_is_per_lookup_not_shared_on_resolver():
    """Two sequential lookups on one resolver get independent budgets.

    This complements the concurrent interleaving test: no deadline state
    is stored on the shared resolver, so a tight failed lookup does not
    shorten a later unrelated lookup.
    """
    clock = VirtualClock()

    def handler(call, request):
        qname = call["qname"]
        if qname == TARGET_EXAMPLE:
            clock.advance_ms(1000)
            return ("error", dns.exception.Timeout("budget consumed"))
        if qname == PLAIN_EXAMPLE:
            return ("message", a_response(request, "plain.example.", "192.0.2.20"))
        raise AssertionError(f"unexpected query for {qname}")

    nameserver = RecordingNameserver(clock, handler)
    resolver = make_sync_resolver(nameserver)

    with virtual_clock(clock):
        with pytest.raises(dns.resolver.ResolutionTimeout):
            resolver.resolve("target.example", dns.rdatatype.A, lifetime=1.0)
        # The clock is now at 1.0s, but the new lookup gets a fresh
        # one-second budget anchored at the current virtual time.
        answer = resolver.resolve("plain.example", dns.rdatatype.A, lifetime=1.0)

    assert [rdata.address for rdata in answer] == ["192.0.2.20"]
    plain_call = [c for c in nameserver.calls if c["qname"] == PLAIN_EXAMPLE][0]
    assert plain_call["timeout"] == pytest.approx(1.0)


def test_resolution_deadline_uses_remaining_time_and_phase_error():
    """The budget primitive caps each attempt and reports phase on expiry."""
    clock = VirtualClock()
    deadline = dns.resolver.ResolutionDeadline(
        lifetime=1.0, per_attempt_timeout=0.4, clock=clock.now
    )

    assert deadline.remaining() == pytest.approx(1.0)
    # The per-attempt cap binds while plenty of budget remains.
    assert deadline.attempt_timeout() == pytest.approx(0.4)

    clock.advance_ms(300)
    assert deadline.remaining() == pytest.approx(0.7)
    assert deadline.attempt_timeout() == pytest.approx(0.4)

    clock.advance_ms(500)  # 0.8s elapsed; the remaining budget now binds.
    assert deadline.remaining() == pytest.approx(0.2)
    assert deadline.attempt_timeout() == pytest.approx(0.2)
    deadline.check(phase="recording UDP", qname=TARGET_EXAMPLE)

    clock.advance_ms(200)  # exactly the full budget consumed.
    with pytest.raises(dns.resolver.ResolutionTimeout) as exc_info:
        deadline.check(
            phase="recording TCP retry after truncation",
            qname=TARGET_EXAMPLE,
            errors=[],
        )

    error = exc_info.value
    assert isinstance(error, dns.resolver.LifetimeTimeout)
    assert isinstance(error, dns.exception.Timeout)
    assert error.phase == "recording TCP retry after truncation"
    assert error.qname == TARGET_EXAMPLE
    assert error.budget == pytest.approx(1.0)
    assert error.kwargs["timeout"] == pytest.approx(1.0)
    assert "target.example." in str(error)
    assert "TCP retry after truncation" in str(error)


def test_cname_only_answer_returned_when_no_answer_allowed():
    """raise_on_no_answer=False keeps the in-message CNAME answer.

    This is the contract used by ``Resolver.canonical_name()`` and the
    AAAA/A lookups in ``resolve_name()``: a CNAME-only response is
    returned as an Answer whose ``canonical_name`` is the chain target,
    instead of triggering another query.
    """
    clock = VirtualClock()

    def handler(call, request):
        return ("message", cname_response(request, "chain.example.", "target.example."))

    nameserver = RecordingNameserver(clock, handler)
    resolver = make_sync_resolver(nameserver)

    with virtual_clock(clock):
        answer = resolver.resolve(
            "chain.example",
            dns.rdatatype.A,
            raise_on_no_answer=False,
            lifetime=1.0,
        )

    assert answer.rrset is None
    assert answer.canonical_name == TARGET_EXAMPLE
    # No alias continuation request was issued.
    assert len(nameserver.calls) == 1
    assert nameserver.calls[0]["qname"] == CHAIN_EXAMPLE
