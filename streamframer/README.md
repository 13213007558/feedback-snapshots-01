# streamframer

A bounded streaming reader for a device that emits two generations of binary
records. It is built on top of [Construct](../) for the actual body parsing but
owns the framing decisions that make short reads safe.

## The problem

Both generations share an identical five-byte prefix:

```
magic(2) | version(1) | body_length(2) | body(body_length bytes)
```

- **V1 (legacy)** body: `kind(1) | payload`. It is self-terminating and has no
  end-of-record confirmation.
- **V2 (current)** body: `seq(4) | kind(1) | payload | crc16(2)`. The trailing
  CRC is the end-of-record confirmation.

A V2 frame whose two CRC bytes have not arrived yet is byte-for-byte a valid V1
frame. A reader that lets whichever parser terminates first "win" will return
that half frame as a healthy legacy record, then be permanently misaligned when
the remaining bytes arrive.

## The rule

A record is handed to a format parser only after **every byte its declared
frame needs is already buffered**. Format is chosen from the `version` prefix,
never from which parser stops first. Therefore:

- a half-arrived V2 frame keeps producing `WAIT` while the transport is open;
- it is delivered as V2 once the CRC bytes arrive;
- if the transport ends first it is rejected as `INCOMPLETE_AT_EOF`, never
  delivered through the V1 compatibility branch.

## Dispositions

Every `poll()` returns exactly one answer:

| Status      | Meaning                                                        |
|-------------|----------------------------------------------------------------|
| `WAIT`      | record still arriving (or clean end of stream); keep reading   |
| `DELIVERED` | one whole, validated record; `value` holds the decoded fields  |
| `REJECTED`  | a complete-but-invalid record; `reason` + `record_offset`      |

Rejections advance past the bad record (or one bad prefix byte when no length
can be trusted), so the next `poll()` inspects the following record.

## Observability and bounded memory

- `reader.journal` records every transport read, every parser `seek`/`tell`,
  and every wait/delivery/rejection with the record's absolute offset.
- The resident buffer holds at most one frame in flight plus one read chunk.
  Repeated `WAIT` polls and retries never allocate extra record copies; parse
  attempts run on a private stream and cannot rewind the real transport.

## Example

```python
from streamframer import RecordReader, Status, BlockableStream, build_v2

sock = BlockableStream(block=1)          # socket-like, releases 1 byte/read
reader = RecordReader(sock)

def on_bytes(chunk):
    sock.feed(chunk)
    while True:
        result = reader.poll()
        if result.waiting:
            return                       # nothing complete yet; wait again
        if result.rejected:
            log.warning("bad record at %s: %s",
                        result.record_offset, result.reason)
            continue                     # reader already resynced
        handle(result.value)             # version, kind, payload, seq, crc
```

Run the tests with:

```sh
.venv/bin/python -m pytest tests_stream/ -q
```
