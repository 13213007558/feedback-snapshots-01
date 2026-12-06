from __future__ import annotations


class Error(Exception):
    pass


class BrokenIndexError(Error):
    pass


class BrokenMftError(Error):
    pass


class FilenameNotAvailableError(Error):
    pass


class FileNotFoundError(Error, FileNotFoundError):
    pass


class MftNotAvailableError(Error):
    pass


class IsADirectoryError(Error, IsADirectoryError):
    pass


class NotADirectoryError(Error, NotADirectoryError):
    pass


class NotAReparsePointError(Error):
    pass


class UsnJournalGenerationError(Error):
    """Raised when a USN journal cursor does not match the identity of the journal being read."""

    def __init__(self, cursor_source: object, source: object):
        self.cursor_source = cursor_source
        self.source = source
        super().__init__(
            f"USN journal source mismatch: cursor was created for {cursor_source!r}, current journal is {source!r}"
        )


class VolumeNotAvailableError(Error):
    pass
