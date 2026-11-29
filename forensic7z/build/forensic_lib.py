"""Shared helpers for the 7z material-review evidence exercise.

Everything reported as evidence is produced by *re-opening* a finished 7z
archive with py7zr and reading members/streams back; nothing is trusted from
the in-memory writer state.
"""
from __future__ import annotations

import hashlib
import os
import zlib
from dataclasses import dataclass
from typing import Any

import py7zr
from py7zr.helpers import filetime_to_dt
from py7zr.io import WriterFactory

PENDING = "待确认"

# 7z coder method IDs seen in this codebase, mapped to readable names.
METHOD_NAMES = {
    "00": "COPY",
    "21": "LZMA2",
    "03030103": "BCJ",
    "030103": "BCJ",
    "0303011b": "PPMD",
    "04f11101": "LZMA",
    "04f11104": "LZMA(BCJ)",
}


class _CapturedStream:
    def __init__(self) -> None:
        self.sha256 = hashlib.sha256()
        self.buffer = bytearray()
        self.size = 0

    def write(self, data: bytes) -> int:
        self.sha256.update(data)
        self.buffer += data
        self.size += len(data)
        return len(data)

    def read(self, length: int | None = None) -> bytes:
        return bytes(self.buffer) if length is None else bytes(self.buffer[:length])

    def seek(self, offset: int, whence: int = 0) -> int:
        return 0

    def flush(self) -> None:
        pass

    def close(self) -> None:
        pass


class MemoryCapture(WriterFactory):
    """Collect every regular-file stream as it is decompressed on readback."""

    def __init__(self) -> None:
        self.products: dict[str, _CapturedStream] = {}

    def create(self, filename: str) -> _CapturedStream:
        product = _CapturedStream()
        self.products[filename] = product
        return product


def write_source_tree(root: str, files: dict[str, tuple[bytes, int]],
                      dir_mtime: int | None = None) -> None:
    """Create *files* under *root*.

    Each value is ``(content, mtime_epoch_seconds)``. Parent directories are
    created; mtimes are pinned explicitly so the timestamp-only case is real.
    Directory mtimes are pinned bottom-up to *dir_mtime* (defaulting to the
    earliest file mtime) so build-time clock values never leak into evidence.
    """
    os.makedirs(root, exist_ok=True)
    for rel, (content, mtime) in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(content)
        os.utime(path, (mtime, mtime))
    if dir_mtime is None:
        dir_mtime = min(mtime for _, mtime in files.values())
    for current, dirnames, filenames in os.walk(root, topdown=False):
        os.utime(current, (dir_mtime, dir_mtime))


def build_archive(archive_path: str, source_root: str, arcname: str,
                  filters: list[dict[str, int]] | None = None,
                  root_mtime: int | None = None) -> None:
    if root_mtime is not None:
        os.utime(source_root, (root_mtime, root_mtime))
    with py7zr.SevenZipFile(archive_path, "w", filters=filters) as archive:
        archive.writeall(source_root, arcname)


def _method_label(raw: bytes) -> str:
    key = raw.hex()
    return f"{METHOD_NAMES.get(key, 'UNKNOWN')}({key})"


def _fmt_time(value: Any) -> str | None:
    if value is None:
        return None
    return str(filetime_to_dt(value))


@dataclass
class ContainerEvidence:
    raw: dict[str, Any]


def collect_evidence(archive_path: str) -> dict[str, Any]:
    """Re-open *archive_path* and return comparable member + stream evidence."""
    result: dict[str, Any] = {
        "archive_path": archive_path,
        "container": {},
        "members": [],
        "readback": {},
        "integrity": {},
    }
    capture = MemoryCapture()
    with py7zr.SevenZipFile(archive_path, "r") as archive:
        # Integrity first, while the worker/pointer are fresh.
        integrity = {
            "test_packed_stream_crc": archive.test(),
            "testzip_bad_member": archive.testzip(),
        }
        # Re-arm the worker before a second decompression pass for readback.
        archive.reset()
        capture_inner = MemoryCapture()
        archive.extractall(factory=capture_inner)
        capture = capture_inner

        header = archive.header
        sig = archive.sig_header
        streams = header.main_streams
        pack = streams.packinfo
        unpack = streams.unpackinfo
        sub = streams.substreamsinfo
        stat = os.stat(archive_path)

        result["container"] = {
            "format_version": f"{int.from_bytes(sig.version[0], 'little')}."
                              f"{int.from_bytes(sig.version[1], 'little')}",
            "file_size_bytes": stat.st_size,
            "raw_archive_sha256": hashlib.sha256(open(archive_path, "rb").read()).hexdigest(),
            "filesystem_inode": stat.st_ino,
            "filesystem_device": stat.st_dev,
            "header_encoded_compressed": bool(archive.encoded_header_mode),
            "next_header_offset_bytes": sig.nextheaderofs,
            "next_header_size_bytes": sig.nextheadersize,
            "next_header_crc32": f"{sig.nextheadercrc:#010x}",
            "header_logical_size_bytes": header.size,
            "solid": bool(archive._is_solid()),
            "folder_count": len(unpack.folders),
            "pack_stream_count": pack.numstreams,
            "pack_stream_sizes_bytes": list(pack.packsizes),
            "pack_stream_packpos": pack.packpos,
            "pack_data_start_file_offset": archive.pack_data_start,
            "pack_stream_crc_defined": list(pack.digestdefined),
            "pack_stream_crcs": ([f"{c:#010x}" for c in pack.crcs] if pack.crcs else []),
            "folders": [
                {
                    "index": index,
                    "coders": [_method_label(coder["method"]) for coder in folder.coders],
                    "solid": bool(folder.solid),
                    "unpack_sizes": list(folder.unpacksizes),
                    "folder_crc_defined": bool(folder.digestdefined),
                    "folder_crc32": (f"{folder.crc:#010x}" if folder.crc is not None else None),
                    "substream_count": sub.num_unpackstreams_folders[index],
                }
                for index, folder in enumerate(unpack.folders)
            ],
        }

        sub_digests = list(sub.digests)
        sub_defined = list(sub.digestsdefined)
        digest_cursor = 0
        for file_member in archive.files:
            info = file_member._file_info
            is_dir = bool(file_member.is_directory)
            entry: dict[str, Any] = {
                "name": file_member.filename,
                "kind": "directory" if is_dir else "file",
                "uncompressed_size_bytes": file_member.uncompressed,
                "empty_stream": file_member.emptystream,
                "stored_crc32": (f"{file_member.crc32:#010x}" if file_member.crc32 is not None else None),
                "last_write_time_utc": _fmt_time(file_member.lastwritetime),
                "creation_time_utc": PENDING,
                "last_access_time_utc": PENDING,
                "posix_mode": (file_member.posix_mode if file_member.posix_mode is not None else PENDING),
                "compressed_size_bytes": file_member.compressed,
                "shares_solid_block_note": (
                    "solid block; per-member compressed size is not stored -> 待确认"
                    if file_member.compressed is None and not is_dir else None
                ),
            }
            if not is_dir and sub_defined:
                if digest_cursor < len(sub_digests):
                    entry["substream_crc32"] = f"{sub_digests[digest_cursor]:#010x}"
                digest_cursor += 1
            result["members"].append(entry)

        result["integrity"] = integrity

    for name, stream in capture.products.items():
        result["readback"][name] = {
            "sha256": stream.sha256.hexdigest(),
            "crc32": f"{zlib.crc32(stream.buffer) & 0xffffffff:#010x}",
            "size_bytes": stream.size,
        }
    return result
