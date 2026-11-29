from __future__ import annotations

import ssl
from dataclasses import dataclass, field

import pytest

from anyio import Event, create_memory_object_stream, create_task_group
from anyio._core._multi_connect import (
    AllCandidatesFailedError,
    ApprovalRegistry,
    AttemptOutcome,
    AttemptRecord,
    race_connect,
)
from anyio.abc import AnyByteStream
from anyio.streams.stapled import StapledObjectStream
from anyio.streams.tls import TLSStream

FAST = "10.0.0.1"
SLOW = "10.0.0.2"
BROKEN = "10.0.0.3"


class Gate:
    """A pause point a dial can block on, observable from the test."""

    def __init__(self) -> None:
        self.reached_event = Event()
        self._release = Event()

    async def wait(self) -> None:
        self.reached_event.set()
        await self._release.wait()

    def open(self) -> None:
        self._release.set()


@dataclass(eq=False)
class TrackedStream(StapledObjectStream[bytes]):
    """A stapled byte stream that records whether it was closed and on which address."""

    address: str = ""
    closed: bool = field(default=False, init=False)

    async def aclose(self) -> None:
        self.closed = True
        await super().aclose()


class MemoryNetwork:
    """
    An in-memory stand-in for the kernel TCP stack.

    A per-address :class:`Gate` lets a test pause a "slow" connection while it is being
    established; addresses marked broken fail with an :class:`OSError` instead of
    returning a stream. Each successful dial produces a pair of tracked byte streams.

    """

    def __init__(self, gates: dict[str, Gate] | None = None) -> None:
        self.gates = gates or {}
        self.broken: set[str] = set()
        self.endpoints: dict[str, tuple[TrackedStream, TrackedStream]] = {}

    async def dial(self, address: str) -> AnyByteStream:
        gate = self.gates.get(address)
        if gate is not None:
            await gate.wait()

        if address in self.broken:
            raise ConnectionRefusedError(f"connection refused by {address}")

        client_send, client_receive = create_memory_object_stream[bytes](8)
        server_send, server_receive = create_memory_object_stream[bytes](8)
        client_stream = TrackedStream(client_send, server_receive, address=address)
        server_stream = TrackedStream(server_send, client_receive, address=address)
        self.endpoints[address] = (client_stream, server_stream)
        return client_stream

    def server_stream(self, address: str) -> TrackedStream:
        return self.endpoints[address][1]

    def client_stream(self, address: str) -> TrackedStream:
        return self.endpoints[address][0]

    async def aclose_all(self) -> None:
        """Close every endpoint the fabric created so none is garbage-collected open."""
        for client_stream, server_stream in self.endpoints.values():
            await client_stream.aclose()
            await server_stream.aclose()


def find(records: list[AttemptRecord], address: str) -> AttemptRecord:
    return next(record for record in records if record.address == address)


def assert_attempt_invariants(records: list[AttemptRecord]) -> None:
    """dial_started must always agree with whether the candidate actually tried."""
    for record in records:
        if record.dial_started:
            assert record.outcome in (
                AttemptOutcome.winner,
                AttemptOutcome.cancelled,
                AttemptOutcome.failed,
                AttemptOutcome.denied,
            )
        else:
            assert record.outcome in (
                AttemptOutcome.not_attempted,
                AttemptOutcome.denied,
            )


class TestMultiConnect:
    async def test_dual_address_race_pauses_loser_and_wraps_winner(
        self,
        server_context: ssl.SSLContext,
        client_context: ssl.SSLContext,
    ) -> None:
        """
        Pure in-memory two-address race. The slow connection is paused mid-dial and its
        approval withdrawn while the result is pending; the fast address wins. Verify
        which stream enters the TLS wrapper, that the paused branch was genuinely
        attempted and then cancelled without leaking a connection, and that data flows
        over the wrapped winner.

        """
        fast_gate = Gate()
        slow_gate = Gate()
        network = MemoryNetwork(gates={FAST: fast_gate, SLOW: slow_gate})
        registry = ApprovalRegistry([FAST, SLOW])
        started: list[str] = []

        # Released once the winner is known, so the in-memory TLS server knows which
        # endpoint to negotiate on.
        winner_ready = Event()
        holder: dict[str, object] = {}

        async def serve_tls() -> None:
            await winner_ready.wait()
            address = str(holder["winner_address"])
            tls_server = await TLSStream.wrap(
                network.server_stream(address),
                server_side=True,
                ssl_context=server_context,
                standard_compatible=False,
            )
            await tls_server.send(await tls_server.receive())
            await tls_server.aclose()

        async def drive() -> None:
            result = await race_connect(
                network, [SLOW, FAST], registry, on_attempt=started.append
            )
            assert_attempt_invariants(result.attempts)

            # Both candidates actually started before either gate was released.
            assert set(started) == {SLOW, FAST}
            slow = find(result.attempts, SLOW)
            fast = find(result.attempts, FAST)

            # The fast, still-approved address wins and supplies the TLS transport.
            assert result.winner_address == FAST
            assert fast.outcome is AttemptOutcome.winner
            assert fast.dial_started is True
            assert result.winner is network.client_stream(FAST)

            # The slow candidate was genuinely attempted but paused, then cancelled.
            assert slow.outcome is AttemptOutcome.cancelled
            assert slow.dial_started is True
            # It never completed its dial, so it opened no stream that could leak.
            assert SLOW not in network.endpoints

            # Hand the winner to the waiting in-memory TLS server and negotiate.
            holder["winner_address"] = result.winner_address
            winner_ready.set()
            tls_client = await TLSStream.wrap(
                result.winner,
                hostname="localhost",
                ssl_context=client_context,
                standard_compatible=False,
            )
            await tls_client.send(b"ping")
            assert await tls_client.receive() == b"ping"
            await tls_client.aclose()

            assert network.client_stream(FAST).closed is True

        async with create_task_group() as tg:
            tg.start_soon(serve_tls)
            tg.start_soon(drive)

            # Wait until both dials have actually started and are parked on gates.
            await slow_gate.reached_event.wait()
            await fast_gate.reached_event.wait()

            # Tighten the rules against the slow candidate while the race is pending,
            # then release only the fast connection so it can win.
            registry.revoke(SLOW)
            assert registry.is_registered(SLOW) is False
            fast_gate.open()

            # drive() and serve_tls() both finish inside this task group.

        await network.aclose_all()

    async def test_revoked_approval_closes_in_flight_stream(self) -> None:
        """
        A rule tightened while a dial is in flight is honored by the post-dial recheck:
        the already-opened stream is closed and the candidate is reported as denied.

        """
        network = MemoryNetwork()
        registry = ApprovalRegistry([SLOW])

        class RevokingDialer:
            async def dial(self, address: str) -> AnyByteStream:
                stream = await network.dial(address)
                registry.revoke(address)
                return stream

        with pytest.raises(AllCandidatesFailedError) as exc_info:
            await race_connect(RevokingDialer(), [SLOW], registry)

        record = find(exc_info.value.attempts, SLOW)
        assert record.outcome is AttemptOutcome.denied
        assert record.dial_started is True
        assert registry.is_registered(SLOW) is False
        assert network.client_stream(SLOW).closed is True

        await network.aclose_all()

    async def test_report_distinguishes_tried_from_never_started(self) -> None:
        """
        On total failure the report still separates an address that was never allowed to
        start from one that was genuinely dialed and then failed.

        """
        network = MemoryNetwork()
        network.broken.add(BROKEN)
        registry = ApprovalRegistry([BROKEN])  # SLOW is intentionally not approved

        with pytest.raises(AllCandidatesFailedError) as exc_info:
            await race_connect(network, [SLOW, BROKEN], registry)

        attempts = exc_info.value.attempts
        assert_attempt_invariants(attempts)
        slow = find(attempts, SLOW)
        broken = find(attempts, BROKEN)

        assert slow.outcome is AttemptOutcome.denied
        assert slow.dial_started is False
        assert slow.error is None

        assert broken.outcome is AttemptOutcome.failed
        assert broken.dial_started is True
        assert isinstance(broken.error, ConnectionRefusedError)

        await network.aclose_all()

    async def test_loser_that_fully_connected_is_closed(self) -> None:
        """A candidate that loses after fully connecting has its stream cleaned up."""
        network = MemoryNetwork()  # no gates: both dials resolve immediately
        registry = ApprovalRegistry([SLOW, FAST])

        result = await race_connect(network, [SLOW, FAST], registry)

        assert_attempt_invariants(result.attempts)
        assert result.winner_address in {SLOW, FAST}
        loser_address = FAST if result.winner_address == SLOW else SLOW
        assert find(result.attempts, loser_address).outcome is AttemptOutcome.cancelled
        assert network.client_stream(loser_address).closed is True
        assert network.client_stream(result.winner_address).closed is False

        await result.winner.aclose()
        await network.aclose_all()

    async def test_single_address_completes(self) -> None:
        """A plain single-address call with no competition completes normally."""
        network = MemoryNetwork()
        registry = ApprovalRegistry([FAST])

        result = await race_connect(network, [FAST], registry)

        assert result.winner_address == FAST
        assert len(result.attempts) == 1
        only = result.attempts[0]
        assert only.outcome is AttemptOutcome.winner
        assert only.dial_started is True
        assert result.winner is network.client_stream(FAST)

        server = network.server_stream(FAST)

        async def echo() -> None:
            await result.winner.send(b"hello")

        async with create_task_group() as tg:
            tg.start_soon(echo)
            assert await server.receive() == b"hello"

        await result.winner.aclose()
        assert network.client_stream(FAST).closed is True
        await network.aclose_all()
