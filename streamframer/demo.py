"""Runnable walk-through of the short-read ambiguity and its resolution.

Run with:  .venv/bin/python -m streamframer.demo
"""

from streamframer import (
    BlockableStream,
    Reason,
    RecordReader,
    Status,
    build_v1,
    build_v2,
    v1_body,
)
from streamframer.protocol import HEADER_SIZE


def main():
    legacy = build_v1(kind=9, payload=b"hello")
    current = build_v2(sequence=42, kind=7, payload=b"world")
    truncated_current = current[:-2]  # CRC confirmation missing

    print("== the ambiguity ==")
    print("truncated V2 parses as a healthy V1 body:")
    parsed = v1_body.parse(truncated_current[HEADER_SIZE:],
                           body_length=len(truncated_current) - HEADER_SIZE)
    print("  legacy would deliver payload =", parsed.payload)

    print("\n== bounded reader, one byte at a time ==")
    sock = BlockableStream(block=1)
    reader = RecordReader(sock)

    for byte in truncated_current:
        sock.feed(bytes((byte,)))
        assert reader.poll().status is Status.WAIT
    print(f"  while {len(truncated_current)} bytes arrive: only WAIT, "
          f"no delivery (buffer={reader.buffered})")

    sock.feed(current[-2:])
    resumed = reader.poll()
    print("  after the CRC bytes arrive:", resumed.status.value,
          "seq =", resumed.value["seq"],
          "payload =", resumed.value["payload"])

    print("\n== real EOF before the confirmation ==")
    sock2 = BlockableStream(block=1)
    reader2 = RecordReader(sock2)
    for byte in truncated_current:
        sock2.feed(bytes((byte,)))
        reader2.poll()
    sock2.close_eof()
    dead = reader2.poll()
    print("  disposition:", dead.status.value, "| reason:", dead.reason.value,
          "| record_offset:", dead.record_offset)
    assert dead.reason is Reason.INCOMPLETE_AT_EOF

    print("\n== healthy mixed stream ==")
    sock3 = BlockableStream(block=2)
    reader3 = RecordReader(sock3)
    wire = legacy + current
    for i in range(0, len(wire), 2):
        sock3.feed(wire[i:i + 2])
        result = reader3.poll()
        if result.ok:
            print("  delivered v%d payload=%r at offset %d"
                  % (result.version, result.value["payload"],
                     result.record_offset))


if __name__ == "__main__":
    main()
