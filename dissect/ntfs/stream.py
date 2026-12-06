from __future__ import annotations

import io
from typing import TYPE_CHECKING, BinaryIO

from dissect.util import lznt1
from dissect.util.stream import RunlistStream

from dissect.ntfs.exceptions import RestrictedReadError

if TYPE_CHECKING:
    from collections.abc import Iterable


class RestrictedStream:
    """Read-only wrapper around a file-like object that restricts reads to registered ranges of the source media.

    Every read is checked against the registered ``(offset, size)`` ranges. A read is only served if the
    requested byte range is fully covered by a registered range, otherwise a
    :class:`~dissect.ntfs.exceptions.RestrictedReadError` is raised before the source is touched. A failed
    read leaves the position of both this wrapper and the source file-like object untouched.

    Streams such as :class:`~dissect.util.stream.RunlistStream` and
    :class:`~CompressedRunlistStream` only read the physical extents they actually need, so sparse runs keep
    returning zeroes without requiring registration, while compressed units may read a registered range
    outside the logical preview window.

    Args:
        fh: The source file-like object.
        ranges: Optional iterable of ``(offset, size)`` tuples to register as readable.
    """

    def __init__(self, fh: BinaryIO, ranges: Iterable[tuple[int, int]] | None = None):
        self._fh = fh
        self._ranges: list[tuple[int, int]] = []
        self._pos = 0

        for offset, size in ranges or ():
            self.add(offset, size)

    def __repr__(self) -> str:
        return f"<RestrictedStream fh={self._fh!r} ranges={self._ranges!r}>"

    def add(self, offset: int, size: int) -> None:
        """Register a range of the source media as readable.

        Overlapping or adjacent ranges are merged.

        Args:
            offset: The start offset of the range.
            size: The size of the range.
        """
        if size < 0:
            raise ValueError("Size must be positive")

        start, end = offset, offset + size
        ranges = []
        placed = False

        for r_start, r_end in self._ranges:
            if r_end < start:
                ranges.append((r_start, r_end))
            elif end < r_start:
                if not placed:
                    ranges.append((start, end))
                    placed = True
                ranges.append((r_start, r_end))
            else:
                start, end = min(start, r_start), max(end, r_end)

        if not placed:
            ranges.append((start, end))

        self._ranges = ranges

    def discard(self, offset: int, size: int) -> None:
        """Unregister a range of the source media, splitting registered ranges if necessary.

        Args:
            offset: The start offset of the range.
            size: The size of the range.
        """
        start, end = offset, offset + size
        ranges = []

        for r_start, r_end in self._ranges:
            if r_end <= start or end <= r_start:
                ranges.append((r_start, r_end))
                continue
            if r_start < start:
                ranges.append((r_start, start))
            if end < r_end:
                ranges.append((end, r_end))

        self._ranges = ranges

    def _is_registered(self, start: int, end: int) -> bool:
        return any(r_start <= start and end <= r_end for r_start, r_end in self._ranges)

    def readable(self) -> bool:
        return True

    def writable(self) -> bool:
        return False

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, pos: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            new_pos = pos
        elif whence == io.SEEK_CUR:
            new_pos = self._pos + pos
        elif whence == io.SEEK_END:
            current = self._fh.tell()
            new_pos = self._fh.seek(0, io.SEEK_END) + pos
            self._fh.seek(current)
        else:
            raise ValueError(f"invalid whence ({whence})")

        if new_pos < 0:
            raise ValueError(f"negative seek position {new_pos}")

        self._pos = new_pos
        return self._pos

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            containing = next((r for r in self._ranges if r[0] <= self._pos < r[1]), None)
            if containing is None:
                raise RestrictedReadError(f"Read at offset {self._pos} is outside the registered ranges")
            n = containing[1] - self._pos

        if n == 0:
            return b""

        start = self._pos
        end = start + n

        if not self._is_registered(start, end):
            raise RestrictedReadError(f"Read of {n} bytes at offset {start} is outside the registered ranges")

        self._fh.seek(start)
        data = self._fh.read(n)
        self._pos = start + len(data)

        return data


class CompressedRunlistStream(RunlistStream):
    """Specialized :class:`~dissect.util.stream.RunlistStream` for reading NTFS compressed streams.

    Args:
        fh: The source file-like object.
        runlist: The runlist for this stream in block units.
        size: The size of the stream. This can be smaller than the total sum of blocks (to account for slack space).
        compression_unit: The compression unit of for this stream.
    """

    def __init__(
        self, fh: BinaryIO, runlist: list[tuple[int, int]], size: int, cluster_size: int, compression_unit: int
    ):
        # RunlistStream has block_size but we want to make cluster_size available to be more in line with NTFS naming
        self.cluster_size = cluster_size
        self.compression_unit = compression_unit
        self.compression_unit_size = cluster_size << compression_unit

        self._cu_blocks = []

        # First use the compression_unit_size to set the alignment of AlignedStream
        super().__init__(fh, runlist, size, self.compression_unit_size)
        # This also sets the block_size of RunlistStream, so reset that to the correct cluster_size
        self.block_size = cluster_size

    @property
    def runlist(self) -> list[tuple[int, int]]:
        return self._runlist

    @runlist.setter
    def runlist(self, runlist: list[tuple[int, int]]) -> None:
        self._runlist = runlist

        runs = []
        block_num = 0
        current = 2**self.compression_unit

        # Build a list of aligned CU blocks
        for lcn, count in runlist:
            while count > 0:
                use = min(count, current)
                runs.append((lcn, use))

                current -= use
                count -= use
                if lcn is not None:
                    lcn += use

                if current == 0:
                    block_num += 1
                    self._cu_blocks.append(runs)
                    runs = []
                    current = 2**self.compression_unit

    def _read(self, offset: int, length: int) -> bytes:
        # Compressed data is split over compression units (typically 64KB, or 16 clusters)
        # Each compression unit is exactly this size. Compressed data uncompresses to this size
        # Since the AlignedStream is aligned to this size, we just have to take care of reading
        # these compression units and decompressing them
        read_list = []

        # Calculate which CU block we should be reading from
        cu_block = offset // self.compression_unit_size
        cu_offset = cu_block * self.compression_unit_size

        total_remaining = self.size - cu_offset

        while length > 0:
            buf = []
            buf_len = 0
            compressed = False

            for lcn, run_count in self._cu_blocks[cu_block]:
                # If a run is followed by a sparse run within the same CU, the run is compressed
                if lcn is None:
                    compressed = True
                    continue

                run_len = run_count * self.block_size
                self._fh.seek(lcn * self.block_size)
                buf.append(self._fh.read(run_len))
                buf_len += run_len

                if buf_len == total_remaining:
                    break

            if not buf:
                # Completely sparse CU
                read_list.append(b"\x00" * self.compression_unit_size)
            elif compressed:
                # Compressed CU
                try:
                    buf.append(b"\x00" * 64)
                    read_list.append(lznt1.decompress(io.BytesIO(b"".join(buf)))[: self.compression_unit_size])
                except Exception:
                    raise IOError("Decompression failed")
            else:
                # Uncompressed CU
                read_list.append(b"".join(buf))

            length -= self.compression_unit_size
            total_remaining -= self.compression_unit_size
            cu_block += 1

        return b"".join(read_list)
