"""Shared block-integrity verification for the Avro container readers.

Both the pure-Python reader (:mod:`fastavro._read_py`) and the Cython
accelerated reader (:mod:`fastavro._read`) drive their block loops through
:func:`iter_verified_blocks`. The verification order is fixed and backend
agnostic:

1. read the block's declared record count (a clean zero-byte read at a block
   boundary means the container ended normally);
2. consume the length-prefixed, possibly compressed block payload;
3. decode exactly the declared number of records from the decompressed
   payload and require the payload to be fully exhausted;
4. read and compare the 16-byte sync marker that closes the block.

A block is yielded (with its already decoded records) only after all four
steps succeed. Consequently the record-level iterator can deliver every
record of a verified block atomically, and a failing block never leaks any
of its half-decoded objects. Every failure is classified with the same
zero-based ``block_index`` / one-based ``block_number`` in both entry
points.

The per-record decoding itself stays backend specific: callers supply a
``decode_records(content, count, block_index)`` callback that uses either
``fastavro._read_py.read_data`` with a :class:`~fastavro.io.binary_decoder.BinaryDecoder`
or the Cython ``_read_data`` entry.
"""

from dataclasses import dataclass
from struct import error as StructError
from typing import Any, Callable, Iterator, List, Optional

from ._read_common import (
    SYNC_SIZE,
    AvroBlockError,
    AvroBlockCountMismatchError,
    AvroBlockTruncatedError,
    AvroSyncMarkerMismatchError,
    MissingCodecError,
)


@dataclass
class VerifiedBlock:
    """A container block that passed every integrity check.

    Attributes
    ----------
    index:
        Zero-based block ordinal (first data block is ``0``).
    number:
        One-based block ordinal (first data block is ``1``).
    offset:
        Byte offset of the block's record count, or ``None`` when the
        underlying stream does not support ``tell()``.
    size:
        Number of container bytes spanned by the block (count through sync),
        or ``None`` when offsets are unavailable.
    num_records:
        The declared record count.
    content:
        The decompressed block payload as a file-like object.
    records:
        The fully decoded records of the block.
    """

    index: int
    number: int
    offset: Optional[int]
    size: Optional[int]
    num_records: int
    content: Any
    records: List[Any]


def _safe_tell(container):
    try:
        return container.tell()
    except (AttributeError, OSError, ValueError):
        return None


def _failure_kwargs(block_index, offset, **extra):
    return {
        "block_index": block_index,
        "block_number": block_index + 1,
        "offset": offset,
        **extra,
    }


def _read_block_count(container, block_index, offset):
    """Read the zig-zag encoded block record count.

    Returns ``None`` for a clean end of container (the first count byte is
    absent). A varint that is cut short raises
    :class:`AvroBlockTruncatedError` attributed to ``block_index``.
    """
    first = container.read(1)
    if not first:
        return None

    byte = first[0]
    value = byte & 0x7F
    shift = 7
    while (byte & 0x80) != 0:
        chunk = container.read(1)
        if not chunk:
            raise AvroBlockTruncatedError(
                f"Avro block {block_index + 1} (index {block_index}): "
                "truncated record count varint at end of block header",
                **_failure_kwargs(block_index, offset, stage="block_count"),
            )
        byte = chunk[0]
        value |= (byte & 0x7F) << shift
        shift += 7

    return (value >> 1) ^ -(value & 1)


def decode_exact_records(content, count, block_index, read_one):
    """Decode exactly ``count`` records from ``content``.

    ``read_one(stream)`` decodes a single record using the backend reader.
    End-of-stream or struct failures while decoding (the block's compressed
    content does not hold the declared number of records) are wrapped as a
    :class:`AvroBlockTruncatedError` carrying how many records had already
    been decoded. Other failures, such as schema resolution errors or
    ``UnicodeDecodeError`` during type promotion, keep their original type.
    """
    records: List[Any] = []
    for _ in range(count):
        try:
            record = read_one(content)
        except AvroBlockTruncatedError:
            raise
        except (EOFError, StructError) as exc:
            # The block's decompressed bytes ended (or became structurally
            # unreadable) before the declared number of records was decoded:
            # the compressed content and the declared record count disagree.
            detail = f": {exc}" if str(exc) else ""
            raise AvroBlockTruncatedError(
                f"Avro block {block_index + 1} (index {block_index}): "
                f"block content does not contain the declared {count} "
                f"record(s); decoded {len(records)} before failure{detail}",
                **_failure_kwargs(
                    block_index,
                    None,
                    stage="records",
                    declared_records=count,
                    decoded_records=len(records),
                ),
            ) from exc
        # Other failures (SchemaResolutionError, UnicodeDecodeError during
        # bytes->string promotion, ...) keep their original type and meaning.
        records.append(record)
    return records


def iter_verified_blocks(
    container: Any,
    sync_marker: bytes,
    read_payload: Callable[[], Any],
    decode_records: Callable[[Any, int, int], List[Any]],
) -> Iterator[VerifiedBlock]:
    """Yield :class:`VerifiedBlock` objects for a well-formed container.

    Parameters
    ----------
    container:
        Raw container stream positioned at the next block's record count.
        Must provide ``read`` and optionally ``tell``.
    sync_marker:
        The 16-byte sync marker stored in the file header.
    read_payload:
        Zero-argument callback that consumes the block's length prefix and
        compressed payload using the backend codec reader and returns the
        decompressed payload stream.
    decode_records:
        Callback ``(content, count, block_index) -> records`` that decodes
        exactly the declared records (typically via
        :func:`decode_exact_records`).
    """
    block_index = 0

    while True:
        offset = _safe_tell(container)
        count = _read_block_count(container, block_index, offset)
        if count is None:
            # No count byte at all: the container ended cleanly after the
            # previous block's sync marker.
            return

        if count < 0:
            raise AvroBlockCountMismatchError(
                f"Avro block {block_index + 1} (index {block_index}): "
                f"implausible negative record count {count}",
                **_failure_kwargs(
                    block_index, offset,
                    stage="block_count", declared_records=count,
                ),
            )

        try:
            content = read_payload()
        except AvroBlockError:
            raise
        except MissingCodecError:
            # Missing optional codec library is an environment/configuration
            # problem, not a corrupt block; keep the original error intact.
            raise
        except EOFError as exc:
            raise AvroBlockTruncatedError(
                f"Avro block {block_index + 1} (index {block_index}): "
                f"truncated compressed block payload: {exc}",
                **_failure_kwargs(
                    block_index, offset,
                    stage="payload", declared_records=count,
                ),
            ) from exc
        except Exception as exc:  # codec decompression failures
            raise AvroBlockTruncatedError(
                f"Avro block {block_index + 1} (index {block_index}): "
                f"block payload could not be decompressed "
                f"({type(exc).__name__}: {exc})",
                **_failure_kwargs(
                    block_index, offset,
                    stage="compression", declared_records=count,
                ),
            ) from exc

        try:
            records = decode_records(content, count, block_index)
        except AvroBlockError:
            raise
        # Decode callbacks route stream shortages through
        # :func:`decode_exact_records`; other failures (notably
        # SchemaResolutionError) must propagate with their original type.

        trailing = content.read(1)
        if trailing:
            raise AvroBlockCountMismatchError(
                f"Avro block {block_index + 1} (index {block_index}): "
                f"declared {count} record(s) but decompressed block content "
                "has trailing bytes",
                **_failure_kwargs(
                    block_index, offset,
                    stage="trailing_bytes", declared_records=count,
                    decoded_records=count,
                ),
            )

        actual_sync = container.read(SYNC_SIZE)
        if len(actual_sync) < SYNC_SIZE:
            raise AvroBlockTruncatedError(
                f"Avro block {block_index + 1} (index {block_index}): "
                f"truncated sync marker (expected {SYNC_SIZE} bytes, "
                f"got {len(actual_sync)})",
                **_failure_kwargs(
                    block_index, offset,
                    stage="sync", declared_records=count,
                    decoded_records=count,
                ),
            )

        if actual_sync != sync_marker:
            raise AvroSyncMarkerMismatchError(
                f"Avro block {block_index + 1} (index {block_index}): "
                "sync marker mismatch: expected "
                f"{sync_marker!r}, found {actual_sync!r}",
                **_failure_kwargs(
                    block_index, offset,
                    stage="sync", declared_records=count,
                    decoded_records=count,
                    expected_sync=sync_marker,
                    actual_sync=actual_sync,
                ),
            )

        end_offset = _safe_tell(container)
        size = None if offset is None or end_offset is None else end_offset - offset

        yield VerifiedBlock(
            index=block_index,
            number=block_index + 1,
            offset=offset,
            size=size,
            num_records=count,
            content=content,
            records=records,
        )

        block_index += 1
