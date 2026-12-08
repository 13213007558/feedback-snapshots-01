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


class AvroBlockError(Exception):
    """Base class for stable, block-attributed Avro container read failures.

    Every error raised while verifying a container block carries the block's
    zero-based ``block_index`` and one-based ``block_number`` so that the
    pure-Python and Cython entry points report the same fault block.

    Attributes
    ----------
    block_index:
        Zero-based ordinal of the failing data block (the first data block
        after the file header is ``0``).
    block_number:
        One-based ordinal of the failing data block (the first data block
        is ``1``).
    offset:
        Byte offset in the container stream where the failing block's record
        count starts, when the stream supports ``tell()``.
    stage:
        Framing stage that failed: ``block_count``, ``payload``,
        ``compression``, ``records``, ``trailing_bytes`` or ``sync``.
    declared_records:
        Record count declared in the block header, when known.
    decoded_records:
        Number of records successfully decoded before the failure, when
        applicable.
    expected_sync / actual_sync:
        The header sync marker and the marker found after the block, for sync
        mismatches.
    """

    kind = "block_error"

    def __init__(
        self,
        message="",
        *,
        block_index=None,
        block_number=None,
        offset=None,
        stage=None,
        declared_records=None,
        decoded_records=None,
        expected_sync=None,
        actual_sync=None,
    ):
        super().__init__(message)
        self.block_index = block_index
        self.block_number = block_number
        self.offset = offset
        self.stage = stage
        self.declared_records = declared_records
        self.decoded_records = decoded_records
        self.expected_sync = expected_sync
        self.actual_sync = actual_sync


class AvroBlockTruncatedError(AvroBlockError, EOFError):
    """A block ends before its declared framing or content is available.

    This covers a cut-off record-count varint, a short compressed payload,
    an incomplete decompression stream and a block whose decompressed bytes
    run out before the declared number of records (or sync marker) are read.
    It is an :class:`EOFError` for backwards compatibility with callers that
    catch the generic end-of-file error.
    """

    kind = "truncated"


class AvroSyncMarkerMismatchError(AvroBlockError, ValueError):
    """The sync marker following a block does not match the header marker.

    It is a :class:`ValueError` for backwards compatibility with callers that
    previously caught ``ValueError("expected sync marker not found")``.
    """

    kind = "sync_mismatch"


class AvroBlockCountMismatchError(AvroBlockError):
    """Block content is inconsistent with its declared record count.

    Raised for an implausible (e.g. negative) declared count or for trailing
    bytes left in the decompressed block after exactly the declared number
    of records has been decoded.
    """

    kind = "record_count_mismatch"


class MissingCodecError(ValueError):
    """Raised when an Avro block uses a codec whose optional library is absent."""


def missing_codec_lib(codec, *libraries):
    def missing(fo):
        raise MissingCodecError(
            f"{codec} codec is supported but you need to install one of the "
            + f"following libraries: {libraries}"
        )

    return missing
