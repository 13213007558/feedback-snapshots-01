#
# p7zr library
#
# Copyright (c) 2019 Hiroshi Miura <miurahr@linux.com>
# Copyright (c) 2004-2015 by Joachim Bauch, mail@joachim-bauch.de
# 7-Zip Copyright (C) 1999-2010 Igor Pavlov
# LZMA SDK Copyright (C) 1999-2010 Igor Pavlov
#
# This library is free software; you can redistribute it and/or
# modify it under the terms of the GNU Lesser General Public
# License as published by the Free Software Foundation; either
# version 2.1 of the License, or (at your option) any later version.
#
# This library is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public
# License along with this library; if not, write to the Free Software
# Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
#


from __future__ import annotations

from typing import Any


class ArchiveError(Exception):
    """Base class for exceptions."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)


class Bad7zFile(ArchiveError):
    """Raised when a file is not a valid 7z archive or its headers are malformed."""


class CrcError(ArchiveError):
    """Exception raised for CRC error when decompression.

    Attributes:
      expected -- expected CRC bytes
      actual -- actual CRC data
      filename -- filename that has CRC error
    """

    def __init__(self, expected: Any, actual: Any, filename: Any) -> None:
        super().__init__(expected, actual, filename)
        self.expected = expected
        self.actual = actual
        self.filename = filename


class UnsupportedCompressionMethodError(ArchiveError):
    """Exception raised for unsupported compression parameter given.

    Attributes:
      data -- unknown property data
      message -- explanation of error
    """

    def __init__(self, data: Any, message: Any) -> None:
        super().__init__(data, message)
        self.data = data
        self.message = message


class DecompressionError(ArchiveError):
    """Raised when extraction fails, for example when a directory cannot be created."""


class InternalError(ArchiveError):
    """Raised on an unexpected internal state; indicates a bug in py7zr."""


class PasswordRequired(Exception):
    """Raised when reading or writing an encrypted archive without a password."""


class DecompressionBombError(ArchiveError):
    """Exception raised when decompressed size exceeds the configured limit."""

    pass


class AbsolutePathError(Exception):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)


class ApprovalDenied(ArchiveError):
    """Raised when the optional approval gate refuses the expanded selection.

    The gate is consulted after directory targets have been expanded to the
    concrete member set that would be handed to a ``WriterFactory`` (or written
    to disk), but before any writer is created or extraction starts.  A gate
    that returns ``False`` rejects the whole selection; a gate that returns an
    allow-list of member names rejects only the members outside that list and
    extraction proceeds with the approved subset.  When the approved subset is
    empty the whole call is refused and this exception is raised.

    Attributes:
        requested_targets: The targets originally passed to
            :meth:`py7zr.SevenZipFile.extract`.
        expanded: The final concrete writable member names, in archive order,
            that the gate was asked to approve.
        denied: The member names refused by the gate.
        reason: Optional explanation supplied by the gate or the caller.
    """

    def __init__(
        self,
        *args: Any,
        requested_targets: Any = None,
        expanded: Any = None,
        denied: Any = None,
        reason: str | None = None,
    ) -> None:
        super().__init__(*args)
        self.requested_targets: list[str] = list(requested_targets) if requested_targets is not None else []
        self.expanded: list[str] = list(expanded) if expanded is not None else []
        self.denied: list[str] = list(denied) if denied is not None else []
        self.reason = reason
