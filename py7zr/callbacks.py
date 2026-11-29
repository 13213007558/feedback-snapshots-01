#!/usr/bin/python -u
#
# p7zr library
#
# Copyright (c) 2020,2021 Hiroshi Miura <miurahr@linux.com>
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

from abc import ABC, abstractmethod


class Callback(ABC):
    """Abstract base class for progress callbacks."""

    @abstractmethod
    def report_start_preparation(self) -> None:
        """report a start of preparation event such as making list of files and looking into its properties."""
        pass  # noqa

    @abstractmethod
    def report_start(self, processing_file_path: str, processing_bytes: str) -> None:
        """report a start event of specified archive file and its input bytes."""
        pass  # noqa

    @abstractmethod
    def report_update(self, decompressed_bytes: str) -> None:
        """report an event when large file is being extracted more than 1 second or when extraction is finished.
        receives a number of decompressed bytes since the last update."""
        pass  # noqa

    @abstractmethod
    def report_end(self, processing_file_path: str, wrote_bytes: str) -> None:
        """report an end event of specified archive file and its output bytes."""
        pass  # noqa

    @abstractmethod
    def report_warning(self, message: str) -> None:
        """report an warning event with its message"""
        pass  # noqa

    @abstractmethod
    def report_postprocess(self) -> None:
        """report a start of post processing event such as set file properties and permissions or creating symlinks."""
        pass  # noqa


class ExtractCallback(Callback):
    """Abstract base class for extraction progress callbacks."""

    pass


class ArchiveCallback(Callback):
    """Abstract base class for progress callbacks."""

    pass


class DiagnosticCallback:
    """Abstract base class for privileged extraction diagnostics.

    A diagnostic callback is intended for observers that are trusted with more
    internal detail than the public :class:`ExtractCallback`. Selective
    extraction from a solid archive still has to decompress every member of the
    shared block to reach the requested ones, including members the caller is
    not allowed to restore. Those traversals must stay invisible on the public
    progress channel; this callback is the only place they surface.

    Privacy contract: diagnostics never carry the name, the uncompressed size or
    the compressed size of a non-selected member. Each traversed-but-skipped
    member is identified only by an opaque, stable index assigned in archive
    order, so operators can correlate log lines without learning archive
    metadata they are not authorized to see.
    """

    def report_solid_traversal(self, folder_index: int, member_index: int) -> None:
        """Report that a non-selected member was decompressed inside a solid block.

        :param folder_index: Zero-based index of the 7z folder (solid block)
            that had to be traversed.
        :param member_index: Opaque zero-based index of the skipped member
            within the block, in archive order. The member name and sizes are
            deliberately omitted.
        """
        pass  # noqa

    def report_solid_block(self, folder_index: int, traversed: int) -> None:
        """Report completion of one solid block traversal.

        :param folder_index: Zero-based index of the 7z folder (solid block).
        :param traversed: Number of non-selected members decompressed solely
            to reach the selected members in this block.
        """
        pass  # noqa
