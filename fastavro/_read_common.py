VERSION = 1
MAGIC = b"Obj" + chr(VERSION).encode()
SYNC_SIZE = 16
HEADER_SCHEMA = {
    "type": "record",
    "name": "org.apache.avro.file.Header",
    "fields": [
        {
            "name": "magic",
            "type": {"type": "fixed", "name": "magic", "size": len(MAGIC)},
        },
        {"name": "meta", "type": {"type": "map", "values": "bytes"}},
        {"name": "sync", "type": {"type": "fixed", "name": "sync", "size": SYNC_SIZE}},
    ],
}


class SchemaResolutionError(Exception):
    pass


def missing_codec_lib(codec, *libraries):
    def missing(fo):
        raise ValueError(
            f"{codec} codec is supported but you need to install one of the "
            + f"following libraries: {libraries}"
        )

    return missing


class AvroBlockError(Exception):
    """Base class for container block failures that carry their location.

    Attributes
    ----------
    container_index:
        Zero-based ordinal of the independent Avro container in the scanned
        stream. A plain single-file read always reports ``0``.
    container_start:
        Byte offset at which the failing container's header begins, when the
        stream supports ``tell()``.
    block_index / block_number:
        Zero-based / one-based ordinal of the failing block *within its
        container*.
    block_offset:
        Byte offset of the block's record count, when the stream supports
        ``tell()``. Also exposed as ``offset`` for compatibility.
    resume_offset:
        Byte offset of the next independent container when the failure is a
        missing tail sync marker that is immediately followed by another
        container's magic bytes; ``None`` otherwise.
    stage:
        ``block_count``, ``payload``, ``compression``, ``records``,
        ``trailing_bytes`` or ``sync``.
    declared_records / actual_records:
        The block's declared record count and the number of records that were
        successfully decoded before the failure (also ``decoded_records``).
    expected_sync / actual_sync:
        The header sync marker and the bytes found where the closing sync
        marker was expected.
    """

    kind = "block_error"

    def __init__(
        self,
        message="",
        *,
        container_index=None,
        container_start=None,
        block_index=None,
        block_offset=None,
        resume_offset=None,
        stage=None,
        declared_records=None,
        actual_records=None,
        expected_sync=None,
        actual_sync=None,
    ):
        super().__init__(message)
        self.container_index = container_index
        self.block_index = block_index
        self.block_number = None if block_index is None else block_index + 1
        self.block_offset = block_offset
        self.offset = block_offset
        self.container_start = container_start
        self.resume_offset = resume_offset
        self.next_container_offset = resume_offset
        self.stage = stage
        self.declared_records = declared_records
        self.actual_records = actual_records
        self.decoded_records = actual_records
        self.expected_sync = expected_sync
        self.actual_sync = actual_sync


class AvroBlockTruncatedError(AvroBlockError, EOFError):
    """A block ended before its declared framing or payload was available.

    Subclasses :class:`EOFError` so callers that already treat a short read as
    an end of file keep working.
    """

    kind = "truncated"


class AvroBlockCountMismatchError(AvroBlockError, ValueError):
    """A block's content does not match the record count it declares."""

    kind = "record_count_mismatch"


class AvroSyncMarkerMismatchError(AvroBlockError, ValueError):
    """The 16-byte sync marker closing a block does not match the header.

    Subclasses :class:`ValueError` for compatibility with the previous
    ``expected sync marker not found`` message.
    """

    kind = "sync_mismatch"


class AvroContainerBoundaryError(AvroBlockError, ValueError):
    """Bytes that cannot belong to either container appear between files."""

    kind = "container_boundary"


def next_container_offset(actual_sync, resume_offset):
    """Locate another container's magic inside bytes read as a sync marker.

    If a block's closing 16-byte sync marker is missing and the next bytes are
    the start of another container's header (``Obj\\x01``), those bytes may be
    split across the marker position. Return the absolute offset at which the
    next container actually starts so a merged scan can resume there.

    ``resume_offset`` is where the 16 bytes were read (the expected sync
    position). Returns ``None`` when the bytes are not a clean boundary.
    """
    if resume_offset is None or actual_sync is None:
        return None
    head = bytes(actual_sync)
    for split in range(len(MAGIC) + 1):
        if head[split:split + len(MAGIC)] == MAGIC:
            return resume_offset + split
    return None

