"""Shared Avro container framing, block verification and merged scanning.

An Avro container is ``header, (block, sync)*``.  A block only belongs to its
container if, in order:

1. its record count is a complete, non-negative zig-zag varint;
2. its length-prefixed payload is complete and decompressible;
3. exactly the declared records fit in the payload and no bytes are left;
4. the 16-byte sync marker that closes the block equals the header marker.

The record readers used to hand records out *while* a block was still being
consumed.  When a damaged block's declared payload length ran into the next
independent container, the following file's first records were delivered as if
they belonged to the damaged file.  :func:`iter_verified_blocks` therefore
validates the whole block first and only then releases it.  Verified blocks are
rewound, so record objects are still decoded lazily, one at a time.

:func:`scan_containers` walks several independent containers (a list of files,
or a single stream holding concatenated containers) and yields
:class:`ScanItem` values tagged with the container they belong to.  A damaged
container produces one failure item with a deterministic block/offset position,
then the scan resumes at the next container, so the next complete file is read
with exactly the same record count as reading it alone.
"""

import json
from io import BytesIO
from struct import error as StructError
from typing import Any, Callable, Iterator, NamedTuple, Optional

from ._read_common import (
    MAGIC,
    SYNC_SIZE,
    AvroBlockCountMismatchError,
    AvroBlockError,
    AvroBlockTruncatedError,
    AvroSyncMarkerMismatchError,
    next_container_offset,
)


class VerifiedBlock(NamedTuple):
    """A block that passed framing, record-count, payload and sync checks."""

    index: int
    offset: Optional[int]
    size: Optional[int]
    num_records: int
    content: Any


class ScanItem(NamedTuple):
    """One merged-scan outcome: a record or a container failure.

    Exactly one of ``record`` / ``failure`` is set.  ``container_index`` is the
    zero-based ordinal of the independent Avro container in the scan, so the
    first and last batch of each file stay attributed to that file.
    """

    container_index: int
    source: Any
    record: Any
    failure: Optional[AvroBlockError]

    @property
    def kind(self) -> str:
        return "failure" if self.failure is not None else "record"


def _safe_tell(stream):
    try:
        return stream.tell()
    except Exception:  # noqa: BLE001 - some streams forbid tell entirely
        return None


def _seekable(stream):
    try:
        stream.seek(0, 2)
        end = stream.tell()
        stream.seek(0)
        return True, end
    except Exception:  # noqa: BLE001
        return False, None


def _read_bytes(stream, size):
    data = stream.read(size)
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    return data


def read_block_count(
    container, *, container_index=0, block_index=0, offset=None, boundary=None
):
    """Read a block's record-count varint, or report a container boundary.

    Returns ``None`` at a clean end of the container.  If the next bytes are
    another container's ``Obj\\x01`` magic, ``boundary`` (a one-item list) is
    given the absolute offset and ``None`` is returned.  A count varint cut
    short is reported as a truncated block.
    """
    first = _read_bytes(container, 1)
    if not first:
        return None

    if first == b"O":
        # ``0x4F`` cannot begin a valid non-negative count: it has no
        # continuation bit and zig-zag-decodes to -40.  It is either the
        # header magic of another container or a damaged count.
        rest = _read_bytes(container, len(MAGIC) - 1)
        if rest == MAGIC[1:]:
            if boundary is not None:
                position = offset
                if position is None:
                    position = _safe_tell(container)
                    if position is not None:
                        position -= len(MAGIC)
                boundary.append(position)
            return None
        if len(rest) < len(MAGIC) - 1:
            raise AvroBlockTruncatedError(
                f"block {block_index + 1} (index {block_index}) of container "
                f"{container_index}: container ended inside a header magic",
                container_index=container_index,
                block_index=block_index,
                block_offset=offset,
                stage="block_count",
            )
        raise AvroBlockCountMismatchError(
            f"block {block_index + 1} (index {block_index}) of container "
            f"{container_index}: implausible negative record count",
            container_index=container_index,
            block_index=block_index,
            block_offset=offset,
            stage="block_count",
        )

    byte = first[0]
    value = byte & 0x7F
    shift = 7
    while (byte & 0x80) != 0:
        chunk = _read_bytes(container, 1)
        if not chunk:
            raise AvroBlockTruncatedError(
                f"block {block_index + 1} (index {block_index}) of container "
                f"{container_index}: truncated record count varint",
                container_index=container_index,
                block_index=block_index,
                block_offset=offset,
                stage="block_count",
            )
        byte = chunk[0]
        value |= (byte & 0x7F) << shift
        shift += 7

    count = (value >> 1) ^ -(value & 1)
    if count < 0:
        raise AvroBlockCountMismatchError(
            f"block {block_index + 1} (index {block_index}) of container "
            f"{container_index}: implausible negative record count {count}",
            container_index=container_index,
            block_index=block_index,
            block_offset=offset,
            stage="block_count",
            declared_records=count,
        )
    return count


def verify_exact_records(
    content,
    count,
    skip_one: Callable[[Any], None],
    *,
    container_index=0,
    block_index=0,
    offset=None,
):
    """Walk exactly ``count`` record boundaries in ``content``.

    Only framing is checked; no record objects are built, keeping memory
    bounded by the block payload.  A stream shortage means the payload does
    not hold the declared count and is reported as truncated.  Semantic
    failures (schema resolution, text decoding) keep their original type.
    """
    for position in range(count):
        try:
            skip_one(content)
        except AvroBlockError:
            raise
        except (EOFError, StructError) as exc:
            detail = f": {exc}" if str(exc) else ""
            raise AvroBlockTruncatedError(
                f"block {block_index + 1} (index {block_index}) of container "
                f"{container_index}: payload does not hold the declared "
                f"{count} record(s); stopped after {position}{detail}",
                container_index=container_index,
                block_index=block_index,
                block_offset=offset,
                stage="records",
                declared_records=count,
                actual_records=position,
            ) from exc


def iter_verified_blocks(
    container,
    sync_marker,
    read_payload: Callable[[], Any],
    verify_records: Callable[[Any, int], None],
    *,
    container_index=0,
    container_start=None,
    boundary=None,
):
    """Yield blocks after verifying count, payload, records and sync marker.

    ``read_payload`` consumes the block's length prefix and compressed payload
    with the backend codec reader and returns the decompressed stream.
    ``verify_records(content, count, block_index, offset)`` walks exactly
    ``count`` record boundaries, leaving ``content`` exhausted on success.

    The closing sync marker is checked before the block is yielded, so no
    record of a damaged block (or of a following container) is released early.
    When another container's header magic starts where a block count is
    expected, the block loop ends cleanly and ``boundary`` receives its offset.
    """
    block_index = 0
    while True:
        offset = _safe_tell(container)
        count = read_block_count(
            container,
            container_index=container_index,
            block_index=block_index,
            offset=offset,
            boundary=boundary,
        )
        if count is None:
            return

        try:
            content = read_payload()
        except AvroBlockError:
            raise
        except ValueError as exc:
            # A missing optional codec library is an environment problem, not
            # a corrupt block: keep the original ValueError/message.
            message = str(exc)
            if "codec is supported but you need to install" in message:
                raise
            codec_problem = exc
            raise AvroBlockTruncatedError(
                f"block {block_index + 1} (index {block_index}) of container "
                f"{container_index}: block payload could not be decompressed "
                f"({type(exc).__name__}: {exc})",
                container_index=container_index,
                container_start=container_start,
                block_index=block_index,
                block_offset=offset,
                stage="compression",
                declared_records=count,
            ) from exc
        except EOFError as exc:
            raise AvroBlockTruncatedError(
                f"block {block_index + 1} (index {block_index}) of container "
                f"{container_index}: truncated block payload: {exc}",
                container_index=container_index,
                container_start=container_start,
                block_index=block_index,
                block_offset=offset,
                stage="payload",
                declared_records=count,
            ) from exc
        except Exception as exc:  # noqa: BLE001 - codec decompression failure
            raise AvroBlockTruncatedError(
                f"block {block_index + 1} (index {block_index}) of container "
                f"{container_index}: block payload could not be decompressed "
                f"({type(exc).__name__}: {exc})",
                container_index=container_index,
                container_start=container_start,
                block_index=block_index,
                block_offset=offset,
                stage="compression",
                declared_records=count,
            ) from exc

        verify_records(content, count, block_index, offset)

        if content.read(1):
            raise AvroBlockCountMismatchError(
                f"block {block_index + 1} (index {block_index}) of container "
                f"{container_index}: declared {count} record(s) but the "
                "payload has trailing bytes",
                container_index=container_index,
                container_start=container_start,
                block_index=block_index,
                block_offset=offset,
                stage="trailing_bytes",
                declared_records=count,
                actual_records=count,
            )

        sync_offset = _safe_tell(container)
        actual_sync = _read_bytes(container, SYNC_SIZE)
        if len(actual_sync) < SYNC_SIZE:
            raise AvroBlockTruncatedError(
                f"block {block_index + 1} (index {block_index}) of container "
                f"{container_index}: truncated sync marker (expected "
                f"{SYNC_SIZE} bytes, got {len(actual_sync)})",
                container_index=container_index,
                container_start=container_start,
                block_index=block_index,
                block_offset=offset,
                stage="sync",
                declared_records=count,
                actual_records=count,
            )

        if actual_sync != sync_marker:
            resume = next_container_offset(actual_sync, sync_offset)
            raise AvroSyncMarkerMismatchError(
                f"expected sync marker not found for block {block_index + 1} "
                f"(index {block_index}) of container {container_index}: "
                f"expected {sync_marker!r}, found {actual_sync!r}",
                container_index=container_index,
                container_start=container_start,
                block_index=block_index,
                block_offset=offset,
                stage="sync",
                declared_records=count,
                actual_records=count,
                expected_sync=sync_marker,
                actual_sync=actual_sync,
                resume_offset=resume,
            )

        try:
            content.seek(0)
        except (AttributeError, OSError):
            pass

        end_offset = _safe_tell(container)
        size = None if offset is None or end_offset is None else end_offset - offset
        yield VerifiedBlock(block_index, offset, size, count, content)
        block_index += 1


def _read_varint(stream):
    chunk = _read_bytes(stream, 1)
    if not chunk:
        return None
    byte = chunk[0]
    value = byte & 0x7F
    shift = 7
    while (byte & 0x80) != 0:
        chunk = _read_bytes(stream, 1)
        if not chunk:
            return None
        byte = chunk[0]
        value |= (byte & 0x7F) << shift
        shift += 7
    return (value >> 1) ^ -(value & 1)


def _read_sized_bytes(stream):
    size = _read_varint(stream)
    if size is None or size < 0:
        return None
    data = _read_bytes(stream, size)
    return data if len(data) == size else None


def looks_like_header(data):
    """Return ``True`` when ``data`` starts with a parseable Avro header."""
    stream = BytesIO(data)
    if _read_bytes(stream, len(MAGIC)) != MAGIC:
        return False
    meta = {}
    try:
        count = _read_varint(stream)
        while count is not None and count != 0:
            if count < 0:
                count = -count
                block_size = _read_varint(stream)
                if block_size is None or block_size < 0:
                    return False
            for _ in range(count):
                key = _read_sized_bytes(stream)
                value = _read_sized_bytes(stream)
                if key is None or value is None:
                    return False
                meta[key] = value
            count = _read_varint(stream)
        if count is None or b"avro.schema" not in meta:
            return False
        json.loads(meta[b"avro.schema"].decode())
        return len(_read_bytes(stream, SYNC_SIZE)) == SYNC_SIZE
    except (ValueError, UnicodeDecodeError):
        return False


def find_next_container(stream, start, *, limit=1 << 20):
    """Return the offset of the next parseable container header at/after start.

    A damaged block may have swallowed the next file's magic inside its payload,
    so searching from the start of the failing block is intentional.  Only
    bounded chunks (``limit`` bytes) are held in memory.  ``None`` means no
    next container was found or the stream cannot seek.
    """
    seekable, end = _seekable(stream)
    if not seekable:
        return None
    if start < 0:
        start = 0
    if start >= end:
        return None
    position = start
    while position < end:
        stream.seek(position)
        chunk = _read_bytes(stream, min(limit, end - position))
        if not chunk:
            break
        index = chunk.find(MAGIC)
        while index != -1:
            candidate = position + index
            stream.seek(candidate)
            sample = _read_bytes(stream, min(limit, end - candidate))
            if looks_like_header(sample):
                return candidate
            index = chunk.find(MAGIC, index + 1)
        position += len(chunk)
    return None


def _source_label(source, fallback):
    name = getattr(source, "name", None)
    if isinstance(name, str):
        return name
    if isinstance(source, (str, bytes)):
        return source
    return fallback


def _annotate(error, container_index, container_start, source):
    if error.container_index is None:
        error.container_index = container_index
    if error.container_start is None:
        error.container_start = container_start
    if getattr(error, "source", None) is None:
        error.source = source
    return error


def _scan_stream(stream, open_reader, reader_schema, reader_kwargs, on_error, source, counter):
    """Yield :class:`ScanItem` values for every container in one stream.

    ``counter`` is a one-item list holding the next global container index;
    this helper advances it so the caller never has to reconstruct indices
    from the yielded items.
    """
    seekable, end = _seekable(stream)
    position = _safe_tell(stream)
    if position is None:
        position = 0
    boundary = []

    while True:
        if seekable and position >= end:
            return
        if seekable:
            stream.seek(position)

        index = counter[0]
        boundary.clear()
        kwargs = dict(reader_kwargs)
        kwargs["_container_boundary"] = boundary
        try:
            entry = open_reader(stream, reader_schema, **kwargs)
        except ValueError as exc:
            failure = _annotate(
                AvroBlockTruncatedError(
                    f"container {index}: cannot read an Avro header: {exc}",
                    container_index=index,
                    container_start=position,
                    stage="header",
                ),
                index,
                position,
                source,
            )
            yield ScanItem(index, source, None, failure)
            if on_error == "raise":
                raise failure from exc
            if not seekable:
                counter[0] = index + 1
                return
            following = find_next_container(stream, position + 1)
            if following is None:
                counter[0] = index + 1
                return
            position = following
            counter[0] = index + 1
            continue

        failed_at = None
        try:
            for record in entry:
                yield ScanItem(index, source, record, None)
        except AvroBlockError as exc:
            failure = _annotate(exc, index, position, source)
            yield ScanItem(index, source, None, failure)
            if on_error == "raise":
                counter[0] = index + 1
                raise
            failed_at = exc.block_offset

        if not seekable:
            counter[0] = index + 1
            return
        if failed_at is not None:
            resume = getattr(entry, "resume_offset", None)
            if resume is None and boundary:
                resume = boundary[0]
            if resume is None:
                resume = find_next_container(stream, failed_at + 1)
        else:
            resume = boundary[0] if boundary else None

        counter[0] = index + 1
        if resume is None or resume <= position:
            return
        position = resume


def scan_containers(
    reader_factory,
    sources,
    reader_schema=None,
    *,
    reader_kwargs=None,
    on_error="report",
):
    """Scan independent Avro containers and yield :class:`ScanItem` values.

    ``sources`` is either a path / readable stream holding one or more
    concatenated containers, or an iterable of such paths / streams.

    ``reader_factory`` is the decoding entry (``fastavro.reader`` or
    ``fastavro._read_py.reader``); ``reader_kwargs`` are forwarded to it.

    Each record carries the zero-based ``container_index`` of the file it
    belongs to.  A damaged container yields exactly one failure item carrying
    the failing ``block_index`` / ``block_offset`` / ``stage``; with
    ``on_error="raise"`` that failure is raised instead.  After a failure the
    scan resumes at the next independent container, so a complete file
    following a damaged one yields exactly the record count it has when read
    alone.
    """
    kwargs = dict(reader_kwargs or {})

    if isinstance(sources, (str, bytes)) or hasattr(sources, "read"):
        source_list = [sources]
    else:
        source_list = list(sources)

    counter = [0]
    for source_number, source in enumerate(source_list):
        opened = None
        if isinstance(source, (str, bytes)):
            opened = open(source, "rb")
            stream = opened
        elif hasattr(source, "read"):
            stream = source
        else:
            raise TypeError(
                "sources must be paths or readable streams, got "
                f"{type(source).__name__}"
            )

        label = _source_label(source, source_number)
        try:
            yield from _scan_stream(
                stream,
                reader_factory,
                reader_schema,
                kwargs,
                on_error,
                label,
                counter,
            )
        finally:
            if opened is not None:
                opened.close()
