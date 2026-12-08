"""Regression tests for jitter-tolerant streaming into the Unpacker.

The suite runs twice: once against the C extension and once with
``MSGPACK_PUREPYTHON=1`` against the pure Python fallback.  Both must report
identical object delivery, ``tell()`` positions and failure classification.

Three fault classes are injected *between the object header and the inner
binary value* of a mid-stream object:

* a short read (fewer bytes than requested, transport still healthy);
* a retryable "temporarily unavailable" signal (BlockingIOError / None);
* an irrecoverable I/O error (ConnectionResetError / generic OSError).

Every underlying ``read(n)`` call and its return value is recorded so the
actual read count and byte accounting can be asserted.
"""

import os
import time

import pytest

import msgpack
from msgpack import (
    FormatError,
    JitterStream,
    OutOfData,
    StreamNotReady,
    TransportError,
    Unpacker,
    packb,
)


class FlakySource:
    """Scripted transport feeding one fixed byte string.

    Every ``read(n)`` is recorded as ``(n, outcome)`` where *outcome* is the
    bytes returned, ``None`` for a non-blocking "no data yet" result, or the
    exception instance that was raised.  Faults are keyed by *byte offset*
    (the position in the payload at which the read starts), which keeps the
    scenario independent of how many reads the unpacker chooses to make:

    * at offset *k*: ``("retry", exc)`` raises *exc* once, then reads normally;
    * at offset *k*: ``("none",)`` returns None once, then reads normally;
    * at offset *k*: ``("fail", exc)`` raises *exc* forever;
    * ``short_at`` / ``short_keep`` truncate the first read that reaches a
      given offset so it returns exactly *short_keep* bytes.

    Once the payload is exhausted, reads return ``b""`` (genuine EOF).
    """

    def __init__(
        self,
        payload,
        offset_script=None,
        short_at=None,
        short_keep=0,
        first_read_action=None,
    ):
        self._payload = payload
        self._pos = 0
        self.offset_script = dict(offset_script or {})
        self._fired = set()
        self.short_at = short_at
        self.short_keep = short_keep
        # Action fired unconditionally on the very first read, regardless of
        # how large that read is.
        self.first_read_action = first_read_action
        self.calls = []
        self.closed = False

    def read(self, n=-1):
        want = n if n and n > 0 else len(self._payload) - self._pos

        if self.first_read_action is not None and "first" not in self._fired:
            self._fired.add("first")
            kind = self.first_read_action[0]
            if kind in ("fail", "retry"):
                exc = self.first_read_action[1]
                self.calls.append((n, exc))
                raise exc
            if kind == "none":
                self.calls.append((n, None))
                return None
            raise AssertionError("unknown first-read action %r" % (self.first_read_action,))

        # A short read fires once, when this read's range reaches short_at:
        # truncate the result so it ends exactly short_keep bytes past that
        # boundary.  This guarantees the following read starts at a known
        # offset (where the injected fault lives), independently of read_size.
        if (
            self.short_at is not None
            and "short" not in self._fired
            and self._pos < self.short_at + self.short_keep
        ):
            boundary_end = self.short_at + self.short_keep
            end = min(boundary_end, self._pos + want)
            chunk = self._payload[self._pos:end]
            self._pos += len(chunk)
            self.calls.append((n, chunk))
            if self._pos >= boundary_end:
                self._fired.add("short")
            return chunk

        action = self.offset_script.get(self._pos)
        if action is not None:
            kind = action[0]
            once_token = ("retry", self._pos)
            if kind == "fail":
                exc = action[1]
                self.calls.append((n, exc))
                raise exc
            if kind in ("retry", "none") and once_token not in self._fired:
                self._fired.add(once_token)
                if kind == "retry":
                    exc = action[1]
                    self.calls.append((n, exc))
                    raise exc
                self.calls.append((n, None))
                return None

        chunk = self._payload[self._pos : self._pos + want]
        self._pos += len(chunk)
        self.calls.append((n, chunk))
        return chunk

    def close(self):
        self.closed = True


class NoSleepJitterStream(JitterStream):
    """JitterStream that records backoff requests instead of sleeping."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.sleeps = []

    def _sleep(self, seconds):
        self.sleeps.append(seconds)


def build_frames():
    first = packb("first")
    middle = packb(b"0123456789abcdef" * 4)  # bin8: header c4 40 + 64 bytes
    last = packb(["last", 1, True])
    return first, middle, last


def make_setup(read_size, fault):
    first, middle, last = build_frames()
    payload = first + middle + last
    header_offset = len(first)  # start of the middle object's bin8 header

    # Every scenario first takes a short read at the middle object's boundary:
    # it returns exactly the 2-byte bin8 header and stops before the inner
    # binary value.  This guarantees the very next transport read begins at
    # header_offset + 2 regardless of read_size, so every fault below is hit
    # deterministically instead of being skipped by a large read.
    short_at = header_offset
    short_keep = 2
    payload_offset = header_offset + 2
    offset_script = {}

    if fault == "short":
        # The short read is the whole fault; every later read succeeds.
        pass
    elif fault == "retry":
        # The read reaching the binary payload stalls once, then recovers.
        offset_script[payload_offset] = (
            "retry",
            BlockingIOError(11, "temporarily unavailable"),
        )
    elif fault == "notready":
        # Zero retry budget: the same stall surfaces as StreamNotReady.
        offset_script[payload_offset] = (
            "retry",
            BlockingIOError(11, "temporarily unavailable"),
        )
    elif fault == "fail":
        # The read reaching the binary payload breaks irrecoverably.
        offset_script[payload_offset] = (
            "fail",
            ConnectionResetError("pipe reset"),
        )
    else:
        raise AssertionError(fault)

    source = FlakySource(
        payload,
        offset_script=offset_script,
        short_at=short_at,
        short_keep=short_keep,
    )
    stream = NoSleepJitterStream(
        source,
        max_wait=(0.0 if fault == "notready" else 0.05),
        initial_delay=0.001,
    )
    unpacker = Unpacker(stream, read_size=read_size)
    return unpacker, stream, source, payload, first, middle, last


@pytest.mark.parametrize("read_size", (1, 7, 16, 64))
@pytest.mark.parametrize("fault", ("short", "retry", "notready", "fail"))
def test_fault_injection(read_size, fault):
    unpacker, stream, source, payload, first, middle, last = make_setup(
        read_size, fault
    )
    delivered = []
    not_ready_count = 0
    transport_error = None

    def next_object():
        # Use unpack() directly (instead of a for-loop) so an object fully
        # decoded before a later failure stays in the delivered list.
        delivered.append(unpacker.unpack())

    if fault == "notready":
        next_object()  # the first object was already buffered
        with pytest.raises(StreamNotReady):
            next_object()  # middle object: the payload read stalls
        not_ready_count += 1
        # Only the first object was delivered; its bin header was read but the
        # inner binary value never arrived, so the object stays in-flight and
        # tell() must remain at the last completed object boundary.
        assert delivered == ["first"]
        assert unpacker.tell() == len(first)
        stream._max_wait = 0.05
        next_object()  # resumes and completes the same middle object
        next_object()
    elif fault == "fail":
        next_object()  # first object completes
        with pytest.raises(TransportError) as excinfo:
            next_object()  # middle object: transport dies mid-way
        transport_error = excinfo.value
    else:
        next_object()
        next_object()
        next_object()

    if fault == "fail":
        assert delivered == ["first"]
        # tell() reports the last fully consumed object.  The middle object's
        # 2-byte bin header arrived before the failure but its object never
        # completed, so it must not move the reported position.
        assert unpacker.tell() == len(first)
        assert isinstance(transport_error.source_error, ConnectionResetError)
        assert transport_error.__cause__ is transport_error.source_error
        # The dead stream keeps failing rather than masquerading as EOF.
        assert stream.closed
        with pytest.raises((TransportError, ValueError)):
            unpacker.unpack()
    else:
        assert not_ready_count == (1 if fault == "notready" else 0)
        assert delivered == ["first", b"0123456789abcdef" * 4, ["last", 1, True]]
        assert unpacker.tell() == len(payload)

    # Audit the raw read log: record the actual read count and prove every
    # returned chunk respects the requested size and the byte totals add up.
    data_bytes = 0
    stall_calls = 0
    for asked, outcome in source.calls:
        if isinstance(outcome, BaseException):
            stall_calls += 1
            assert fault in ("retry", "notready", "fail")
        elif outcome is None:
            stall_calls += 1
        else:
            assert len(outcome) <= asked
            data_bytes += len(outcome)

    if fault == "fail":
        # The stream died before the inner binary value; only the first object
        # plus the 2-byte bin header were physically delivered.
        assert data_bytes == len(first) + 2
        assert stall_calls == 1
    else:
        assert data_bytes == len(payload)
        assert stall_calls == (1 if fault in ("retry", "notready") else 0)

    assert len(source.calls) >= 2


def test_retry_resumes_same_object_without_duplication():
    """The object interrupted by StreamNotReady is resumed, not restarted."""
    first = packb(1)
    middle = packb(b"binary-payload")
    payload = first + middle + packb("done")

    # Deliver exactly the 1-byte first object with a short read, then stall
    # the read that starts the second object; with a zero budget it surfaces
    # immediately as StreamNotReady.
    source = FlakySource(
        payload,
        offset_script={1: ("retry", BlockingIOError(11, "EAGAIN"))},
        short_at=0,
        short_keep=1,
    )
    stream = NoSleepJitterStream(source, max_wait=0.0)
    unpacker = Unpacker(stream, read_size=4)

    assert unpacker.unpack() == 1
    with pytest.raises(StreamNotReady):
        unpacker.unpack()
    assert unpacker.tell() == len(first)
    # No sleeping happens with a zero budget.
    assert stream.sleeps == []
    stream._max_wait = 1.0
    assert unpacker.unpack() == b"binary-payload"
    assert unpacker.tell() == len(first) + len(middle)
    assert unpacker.unpack() == "done"


def test_genuine_eof_is_not_a_transport_error():
    """A clean end of stream ends iteration without raising."""
    payload = packb("only")
    source = FlakySource(payload)
    unpacker = Unpacker(NoSleepJitterStream(source, max_wait=0.05), read_size=4)
    assert list(unpacker) == ["only"]
    assert unpacker.tell() == len(payload)
    # The final read is an ordinary empty result, not an exception.
    assert source.calls[-1] == (4, b"")


def test_truncated_stream_is_incomplete_data_not_transport():
    """EOF in the middle of an object is OutOfData, not a transport failure."""
    complete = packb("ok")
    truncated = b"\xc4\x10" + b"short"  # bin8 claims 16 bytes, only 5 follow
    source = FlakySource(complete + truncated)
    unpacker = Unpacker(NoSleepJitterStream(source, max_wait=0.0), read_size=8)

    assert unpacker.unpack() == "ok"
    with pytest.raises(OutOfData):
        unpacker.unpack()
    assert all(
        not isinstance(outcome, BaseException) for _, outcome in source.calls
    )


def test_format_error_is_distinct_from_transport():
    """Bad bytes are FormatError even when delivered over a jittery stream."""
    payload = packb(1) + b"\xc1" + packb(2)  # 0xC1 is an undefined tag.
    # Stall on the very first read, before any object is decoded.
    source = FlakySource(
        payload, offset_script={0: ("retry", BlockingIOError(11, "EAGAIN"))}
    )
    stream = NoSleepJitterStream(source, max_wait=0.05)
    unpacker = Unpacker(stream, read_size=4)

    assert unpacker.unpack() == 1
    with pytest.raises(FormatError):
        unpacker.unpack()
    assert not issubclass(FormatError, TransportError)
    assert issubclass(FormatError, msgpack.UnpackException)
    assert issubclass(TransportError, msgpack.UnpackException)
    assert issubclass(StreamNotReady, msgpack.UnpackStreamError)


def test_unrecoverable_io_preserves_consumed_position():
    """After TransportError, tell() reflects all bytes physically read."""
    first = packb({"a": 1})  # 4 bytes
    second = packb(b"x" * 32)
    payload = first + second

    # The first read returns the whole first object; the next read (which
    # starts the second object) breaks the transport irrecoverably.
    source = FlakySource(
        payload,
        offset_script={len(first): ("fail", ConnectionResetError("broken pipe"))},
        short_at=0,
        short_keep=len(first),
    )
    stream = NoSleepJitterStream(source, max_wait=0.05)
    unpacker = Unpacker(stream, read_size=16)

    assert unpacker.unpack() == {"a": 1}
    with pytest.raises(TransportError):
        unpacker.unpack()
    # Only the first object's bytes were read; tell() must not roll them back.
    assert unpacker.tell() == len(first)
    fatal = [
        outcome for _, outcome in source.calls if isinstance(outcome, BaseException)
    ]
    assert fatal and isinstance(fatal[0], ConnectionResetError)


class ReplaySource:
    """Replays the exact read-size sequence recorded from another run."""

    def __init__(self, recorded_sizes, payload):
        self._sizes = list(recorded_sizes)
        self._payload = payload
        self._pos = 0
        self.calls = []

    def read(self, n=-1):
        idx = len(self.calls)
        self.calls.append(n)
        if idx < len(self._sizes):
            assert n == self._sizes[idx]
        chunk = self._payload[
            self._pos : self._pos + (n if n and n > 0 else None)
        ]
        self._pos += len(chunk)
        return chunk


def test_file_entry_consumption_matches_other_implementation():
    """tell() and delivered objects agree for file-like and fed entry points.

    The same jittery read pattern is driven through the Unpacker's file-like
    entry; the resulting object boundaries and byte offsets must match a
    straightforward feed()-based decode, in both the C and pure Python builds.
    """
    objects = ["a", 1, b"bin", [1, 2], {"k": "v"}, None, True]
    frames = [packb(o) for o in objects]
    payload = b"".join(frames)
    offsets = []
    cursor = 0
    for frame in frames:
        cursor += len(frame)
        offsets.append(cursor)

    # A short read at offset 0 (2 bytes), a retryable stall at offset 4, and a
    # None ("no data yet") result at offset 7, all keyed by byte position.
    source = FlakySource(
        payload,
        offset_script={
            4: ("retry", BlockingIOError(11, "EAGAIN")),
            7: ("none",),
        },
        short_at=0,
        short_keep=2,
    )
    stream = NoSleepJitterStream(source, max_wait=0.05)
    unpacker = Unpacker(stream, read_size=5)
    seen = []
    positions = []
    for obj in unpacker:
        seen.append(obj)
        positions.append(unpacker.tell())

    assert seen == objects
    assert positions == offsets
    assert positions[-1] == len(payload)

    # Replay the identical read-size pattern to prove determinism and that the
    # file-like entry consumes exactly the bytes a plain feed() would.
    replay_sizes = [n for n, _ in source.calls]
    replay = ReplaySource(replay_sizes, payload)
    unpacker2 = Unpacker(NoSleepJitterStream(replay, max_wait=0.05), read_size=5)
    assert list(unpacker2) == objects
    assert unpacker2.tell() == len(payload)

    # And the pure feed()-based consumer reaches the same final position.
    fed = Unpacker()
    fed.feed(payload)
    assert list(fed) == objects
    assert fed.tell() == len(payload)

    if os.environ.get("MSGPACK_PUREPYTHON"):
        assert msgpack.Unpacker.__module__ == "msgpack.fallback"
    else:
        assert "cmsgpack" in msgpack.Unpacker.__module__


def test_backoff_is_idle_not_busy_wait():
    """Waiting on an unavailable source sleeps instead of spinning.

    A busy loop would pin a CPU core near 100%; sleeping keeps the process
    close to its idle baseline (requirement: no more than +5 percentage
    points of single-process CPU during the wait).
    """
    stalls = 20

    class SlowSource:
        def __init__(self):
            self.attempts = 0

        def read(self, n=-1):
            self.attempts += 1
            if self.attempts <= stalls:
                raise BlockingIOError(11, "EAGAIN")
            # One complete 1-byte object once the transport recovers.
            return b"\x01"

    stream = JitterStream(
        SlowSource(), max_wait=5.0, initial_delay=0.01, max_delay=0.01
    )

    # Mimic the unpacker: re-enter read() whenever it has no complete object
    # yet.  Every stall is absorbed inside one read() call via backoff, so the
    # surrounding loop stays idle rather than spinning.
    cpu_before = time.process_time()
    wall_before = time.monotonic()
    chunks = []
    while not chunks:
        chunk = stream.read(16)
        if chunk:
            chunks.append(chunk)
    wall_elapsed = time.monotonic() - wall_before
    cpu_elapsed = time.process_time() - cpu_before

    assert b"".join(chunks) == b"\x01"
    assert stream.source.attempts == stalls + 1
    # 20 backoffs of ~10ms each.
    assert wall_elapsed >= 0.15
    cpu_percent = 100.0 * cpu_elapsed / wall_elapsed
    assert cpu_percent < 5.0, f"busy wait detected: {cpu_percent:.1f}% CPU"

    # The same waiting happens transparently through the Unpacker, which owns
    # the re-enter-read() loop itself.
    stream2 = JitterStream(
        SlowSource(), max_wait=5.0, initial_delay=0.01, max_delay=0.01
    )
    assert Unpacker(stream2, read_size=16).unpack() == 1
    assert stream2.source.attempts == stalls + 1


def test_transport_error_chains_original_exception():
    source = FlakySource(
        b"\xc4\x05",
        offset_script={0: ("fail", OSError("io error"))},
    )
    stream = JitterStream(source, max_wait=0.01)
    with pytest.raises(TransportError) as excinfo:
        stream.read(8)
    assert str(excinfo.value.source_error) == "io error"
    assert excinfo.value.__cause__ is excinfo.value.source_error
    assert stream.closed
