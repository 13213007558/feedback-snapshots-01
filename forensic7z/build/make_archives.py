"""Build the three small local 7z archives used for the material review.

Each archive embeds two member sub-trees, ``v1`` and ``v2``, so the before/after
relationship is visible inside a single re-openable archive:

  case_add.7z     -> v2 gains a new member (content: added file)
  case_modify.7z  -> same names/times, one member's bytes change (content)
  case_mtime.7z   -> identical bytes/hashes, only last-write time changes

All source files are pinned with os.utime; build order and compression are
deterministic. Archives are written outside their own source trees.
"""
from __future__ import annotations

import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from forensic_lib import build_archive, write_source_tree  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
WORK = os.path.normpath(os.path.join(HERE, "..", "build", "trees"))
ARCHIVES = os.path.normpath(os.path.join(HERE, "..", "archives"))

T1 = 1_000_000_000  # 2001-09-09 01:46:40 UTC
T2 = 1_100_000_000  # 2004-11-09 11:33:20 UTC


def case_add() -> None:
    root = os.path.join(WORK, "add")
    shutil.rmtree(root, ignore_errors=True)
    common = {"keep.txt": (b"shared baseline text\n", T1)}
    write_source_tree(os.path.join(root, "v1"), common)
    write_source_tree(
        os.path.join(root, "v2"),
        {
            **common,
            "added.txt": (b"this member only exists in v2\n", T1),
        },
    )
    build_archive(os.path.join(ARCHIVES, "case_add.7z"), root, "case_add", root_mtime=T1)


def case_modify() -> None:
    root = os.path.join(WORK, "modify")
    shutil.rmtree(root, ignore_errors=True)
    # Same names AND same timestamps; only note.txt bytes differ.
    write_source_tree(
        os.path.join(root, "v1"),
        {
            "keep.txt": (b"shared baseline text\n", T1),
            "note.txt": (b"original note payload\n", T1),
        },
    )
    write_source_tree(
        os.path.join(root, "v2"),
        {
            "keep.txt": (b"shared baseline text\n", T1),
            "note.txt": (b"REWRITTEN note payload!!\n", T1),
        },
    )
    build_archive(os.path.join(ARCHIVES, "case_modify.7z"), root, "case_modify", root_mtime=T1)


def case_mtime() -> None:
    root = os.path.join(WORK, "mtime")
    shutil.rmtree(root, ignore_errors=True)
    files = {
        "keep.txt": (b"shared baseline text\n", T1),
        "note.txt": (b"stable note payload\n", T1),
    }
    write_source_tree(os.path.join(root, "v1"), files)
    # Byte-identical content; note.txt only gets a newer mtime.
    write_source_tree(
        os.path.join(root, "v2"),
        {
            "keep.txt": (b"shared baseline text\n", T1),
            "note.txt": (b"stable note payload\n", T2),
        },
    )
    build_archive(os.path.join(ARCHIVES, "case_mtime.7z"), root, "case_mtime", root_mtime=T1)


def main() -> None:
    os.makedirs(ARCHIVES, exist_ok=True)
    case_add()
    case_modify()
    case_mtime()
    for name in sorted(os.listdir(ARCHIVES)):
        path = os.path.join(ARCHIVES, name)
        print(f"{name}\t{os.path.getsize(path)} bytes")


if __name__ == "__main__":
    main()
