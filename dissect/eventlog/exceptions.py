from __future__ import annotations


class Error(Exception):
    pass


class MalformedElfChnkException(Error):
    pass


class BxmlException(Error):
    pass


class UnknownSignatureException(Error):
    pass


class BookmarkError(Error):
    """Base class for recovery bookmark problems."""


class BookmarkFormatError(BookmarkError):
    """The bookmark file is missing required fields or uses an unsupported format version."""


class BookmarkSourceMismatch(BookmarkError):
    """A bookmark is bound to a different source archive than the one opened.

    Raised when the source identity recorded in a recovery bookmark does not match the
    archive currently being imported (for example after the log file was replaced or
    rotated, or when a bookmark is pointed at another file that happens to reuse record
    numbers). The bookmark can never be resumed against the new source.
    """

    def __init__(self, message: str, *, bookmark_source: object = None, current_source: object = None) -> None:
        super().__init__(message)
        self.bookmark_source = bookmark_source
        self.current_source = current_source
