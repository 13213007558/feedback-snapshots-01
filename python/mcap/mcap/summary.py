from typing import Dict, List, Optional, Tuple

from .records import (
    AttachmentIndex,
    Channel,
    ChunkIndex,
    MetadataIndex,
    Schema,
    Statistics,
)


class Summary:
    def __init__(self) -> None:
        """contains information from the summary section of an MCAP.
        :ivar schemas: a dict of schema ID to schema record.
        :ivar channels: a dict of channel ID to channel record.
        :ivar chunk_indexes: a list of ChunkIndex records, indicating the offset and content of
            Chunk records in the MCAP.
        :ivar attachment_indexes: a list of AttachmentIndex records, indicating the offset of
            attachments in the MCAP.
        :ivar metadata_indexes: a list of MetadataIndex records, indicating the offset of metadata
            records in the MCAP.
        :ivar truncated: True when the summary section ended before every record could be read,
            typically because the writer crashed while flushing the tail of the file. The records
            collected here are only a prefix of the full summary, so the chunk indexes cannot be
            trusted to cover the whole data section.
        """
        self.statistics: Optional[Statistics] = None
        self.schemas: Dict[int, Schema] = {}
        self.channels: Dict[int, Channel] = {}
        self.chunk_indexes: List[ChunkIndex] = []
        self.attachment_indexes: List[AttachmentIndex] = []
        self.metadata_indexes: List[MetadataIndex] = []
        self.truncated: bool = False

    @property
    def indexes_complete(self) -> bool:
        """Whether the chunk indexes describe the whole data section.

        ``False`` means the summary was truncated, so any chunk indexes only cover a prefix of the
        file. Random-access queries must not rely on them to reach every message; a forward scan of
        the data section is required instead.

        A summary with no chunk indexes is not "incomplete": it describes an unchunked file (or one
        written without chunk indexes), which readers handle through a normal forward scan. The
        presence or absence of chunk indexes is checked separately by the reader.
        """
        return not self.truncated

    @property
    def readable_message_time_range(self) -> Optional[Tuple[int, int]]:
        """The ``(message_start_time, message_end_time)`` range the retained chunk indexes can
        reach, or ``None`` when no chunk index survived.

        On a truncated summary this is the confirmed readable span, which may end before the data
        section actually does. It must not be advertised as the file's full time range.
        """
        if not self.chunk_indexes:
            return None
        return (
            min(index.message_start_time for index in self.chunk_indexes),
            max(index.message_end_time for index in self.chunk_indexes),
        )
