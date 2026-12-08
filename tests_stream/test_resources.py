"""Resident buffer stays bounded and retries never accumulate memory."""

import tracemalloc

from streamframer import (
    BlockableStream,
    Reason,
    RecordReader,
    Status,
    build_v2,
)


def test_repeated_wait_polls_do_not_grow_resident_buffer():
    v2 = build_v2(1, 1, b"steady")
    partial = v2[:-2]
    stream = BlockableStream(block=1)
    reader = RecordReader(stream)

    for byte in partial:
        stream.feed(bytes((byte,)))
        assert reader.poll().waiting

    high_water = reader.buffered
    assert high_water == len(partial)

    # Polling again with no new data must not buffer or allocate record copies.
    for _ in range(100):
        assert reader.poll().waiting
        assert reader.buffered == high_water


def test_retries_after_corruption_keep_buffer_bounded():
    good = build_v2(1, 1, b"abc")
    bad = good[:-1] + bytes((good[-1] ^ 0xFF,))
    stream = BlockableStream(block=len(bad))
    reader = RecordReader(stream)

    peaks = []
    for _ in range(50):
        stream.feed(bad)
        result = reader.poll()
        assert result.rejected
        assert result.reason is Reason.CRC_MISMATCH
        peaks.append(reader.buffered)

    # Every corrupt record is fully consumed; nothing lingers between records.
    assert reader.buffered == 0
    assert max(peaks) <= len(bad)


def test_long_stream_peak_buffer_bounded_by_largest_frame():
    frames = b"".join(build_v2(i, 1, b"x" * (i % 32)) for i in range(200))
    largest = max(
        len(build_v2(i, 1, b"x" * (i % 32))) for i in range(200)
    )
    stream = BlockableStream(block=7)
    reader = RecordReader(stream)
    stream.feed(frames)

    delivered = 0
    peak = 0
    while True:
        result = reader.poll()
        peak = max(peak, reader.buffered)
        if result.ok:
            delivered += 1
        elif result.status is Status.WAIT:
            break

    assert delivered == 200
    # One frame in flight plus at most one partial read chunk of slack.
    assert peak <= largest + reader._chunk_size


def test_no_unbounded_growth_across_cycles():
    good = build_v2(5, 1, b"mem")
    stream = BlockableStream(block=len(good))
    reader = RecordReader(stream)

    tracemalloc.start()
    snap_before = tracemalloc.take_snapshot()
    for _ in range(300):
        stream.feed(good)
        assert reader.poll().ok
    snap_after = tracemalloc.take_snapshot()
    tracemalloc.stop()

    stats = snap_after.compare_to(snap_before, "filename")
    reader_file = reader.__module__.replace(".", "/") + "/reader.py"
    growth = sum(stat.size_diff for stat in stats
                 if reader_file in stat.traceback[0].filename)
    # The journal retains one event per read/delivery, which is intentional
    # observability; the parsing machinery itself must not leak frame copies.
    assert reader.buffered == 0
    assert growth <= len(good) * 2, growth
