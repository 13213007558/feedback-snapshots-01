"""Throughput must stay within 15% of a healthy small-message baseline.

The baseline is not a bare ``read`` loop; that would measure almost nothing.
It is the realistic *predecessor* reader: a single-generation streaming
framer that already does incremental socket reads, accumulates and compacts
a buffer, returns a result object per record, and keeps the same event
journal.  What it lacks is the multi-version short-read protection - version
dispatch, the wait/EOF state machine and the payload cap.  Retention is
therefore the price of the safety guarantees on an otherwise identical
healthy small-message workload.
"""

import time


from streamframer import (
    HEADER_SIZE,
    Disposition,
    Journal,
    PartialStream,
    RecordReader,
    Status,
    build_v1,
)

MESSAGES = 20_000
PAYLOAD = b"ping"
BLOCK = 4096


def _wire():
    return b"".join(build_v1(kind=1, payload=PAYLOAD) for _ in range(MESSAGES))


class LegacySingleVersionFramer:
    """Predecessor reader: journaled, buffered, but no version safety."""

    def __init__(self, stream):
        self._stream = stream
        self._buffer = bytearray()
        self._consumed = 0
        self.journal = Journal()

    def poll(self):
        while True:
            if len(self._buffer) < HEADER_SIZE:
                chunk = self._stream.read(BLOCK)
                if not chunk:
                    return Disposition(Status.WAIT, detail="end of stream")
                self._buffer.extend(chunk)
                self.journal.record_read(self._consumed, len(chunk))
                continue

            offset = self._consumed
            body_length = (self._buffer[3] << 8) | self._buffer[4]
            total = HEADER_SIZE + body_length
            if len(self._buffer) < total:
                chunk = self._stream.read(BLOCK)
                if not chunk:
                    return Disposition(Status.WAIT, detail="end of stream")
                self._buffer.extend(chunk)
                self.journal.record_read(self._consumed, len(chunk))
                continue

            value = {
                "version": 1,
                "record_offset": offset,
                "kind": self._buffer[HEADER_SIZE],
                "payload": bytes(self._buffer[HEADER_SIZE + 1:total]),
            }
            del self._buffer[:total]
            self._consumed += total
            self.journal.record_deliver(offset, 1, total)
            return Disposition(Status.DELIVERED, record_offset=offset,
                               version=1, size=total, value=value)


def _consume(framer):
    delivered = 0
    while True:
        result = framer.poll()
        if result.ok:
            assert result.value["payload"] == PAYLOAD
            delivered += 1
        else:
            assert result.status is Status.WAIT
            break
    return delivered


def _time_runs(factory, runs=5):
    best = float("inf")
    count = 0
    for _ in range(runs):
        framer = factory()
        start = time.perf_counter()
        count = _consume(framer)
        elapsed = time.perf_counter() - start
        best = min(best, elapsed)
    return count, best


def test_bounded_reader_retains_85_percent_of_baseline():
    wire = _wire()

    baseline_count, baseline_seconds = _time_runs(
        lambda: LegacySingleVersionFramer(PartialStream(wire, BLOCK)))
    bounded_count, bounded_seconds = _time_runs(
        lambda: RecordReader(PartialStream(wire, BLOCK)))

    assert baseline_count == MESSAGES
    assert bounded_count == MESSAGES

    baseline_rate = MESSAGES / baseline_seconds
    bounded_rate = MESSAGES / bounded_seconds
    ratio = bounded_rate / baseline_rate

    print(
        f"\nbaseline={baseline_rate:,.0f} msg/s "
        f"bounded={bounded_rate:,.0f} msg/s retention={ratio:.2%}"
    )
    assert ratio >= 0.85
