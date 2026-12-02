"""Tests for the optional approval gate on the member selection entry point.

The gate is attached to :meth:`py7zr.SevenZipFile.extract` (and
``extractall``).  Directory targets are expanded to their concrete
descendant members before the gate runs and before any
:class:`py7zr.io.WriterFactory` writer is created, so the approved set is
bound to the actual selection.  Plain single-file selection without an
approval keeps the historical behavior.
"""

from __future__ import annotations

import io
import pathlib

import pytest

import py7zr
from py7zr import ApprovalDenied, Py7zIO, WriterFactory

ROOT_MEMBERS = {
    "README.md": "README root member content\n",
    "overview.txt": "OVERVIEW root member content\n",
    "numbers.csv": "a,b,c\n1,2,3\n",
}
DOC_MEMBERS = {
    "docs/guide.txt": "docs guide content line\n",
    "docs/private.txt": "docs private member content\n",
}
ALL_FILES = {**ROOT_MEMBERS, **DOC_MEMBERS}
ARCHIVE_ORDER = ["README.md", "overview.txt", "numbers.csv", "docs", "docs/guide.txt", "docs/private.txt"]
DOC_WRITABLE = ["docs/guide.txt", "docs/private.txt"]


class RecordingIO(Py7zIO):
    def __init__(self, filename: str, on_close=None) -> None:
        self.filename = filename
        self._buffer = io.BytesIO()
        self._on_close = on_close
        self.closed = False

    def write(self, s: bytes | bytearray) -> int:
        return self._buffer.write(s)

    def read(self, size: int | None = None) -> bytes:
        return self._buffer.read(size)

    def seek(self, offset: int, whence: int = 0) -> int:
        return self._buffer.seek(offset, whence)

    def flush(self) -> None:
        self._buffer.flush()

    def size(self) -> int:
        return len(self._buffer.getvalue())

    def close(self) -> None:
        self.closed = True
        self._buffer.seek(0)
        if self._on_close is not None:
            self._on_close(self.filename)


class RecordingFactory(WriterFactory):
    """WriterFactory that records every writer actually created and closed."""

    def __init__(self) -> None:
        self.created: list[str] = []
        self.close_order: list[str] = []
        self.products: dict[str, RecordingIO] = {}

    def create(self, filename: str) -> Py7zIO:
        product = RecordingIO(filename, on_close=self.close_order.append)
        self.created.append(filename)
        self.products[filename] = product
        return product


def build_sample_archive(tmp_path: pathlib.Path) -> pathlib.Path:
    """Create a temp archive with three plain members and one directory."""
    archive_path = tmp_path / "sample-approval.7z"
    docs_stage = tmp_path / "docs-stage"
    docs_stage.mkdir()
    for name, content in DOC_MEMBERS.items():
        (docs_stage / pathlib.Path(name).name).write_text(content, encoding="utf-8")
    with py7zr.SevenZipFile(archive_path, "w") as archive:
        for name, content in ROOT_MEMBERS.items():
            archive.writestr(content, name)
        archive.writeall(docs_stage, "docs")
    return archive_path


@pytest.mark.security
@pytest.mark.api
def test_archive_fixture_layout(tmp_path):
    archive_path = build_sample_archive(tmp_path)
    with py7zr.SevenZipFile(archive_path) as archive:
        assert archive.namelist() == ARCHIVE_ORDER
        directory = next(member for member in archive.files if member.filename == "docs")
        assert directory.is_directory


@pytest.mark.security
@pytest.mark.api
def test_single_file_selection_without_approval_unchanged(tmp_path):
    archive_path = build_sample_archive(tmp_path)

    factory = RecordingFactory()
    with py7zr.SevenZipFile(archive_path) as archive:
        archive.extract(targets=["README.md"], factory=factory)
    assert factory.created == ["README.md"]
    assert factory.products["README.md"].read() == ROOT_MEMBERS["README.md"].encode()

    output_dir = tmp_path / "disk-single"
    with py7zr.SevenZipFile(archive_path) as archive:
        archive.extract(path=output_dir, targets=["numbers.csv"])
    assert (output_dir / "numbers.csv").read_text(encoding="utf-8") == ROOT_MEMBERS["numbers.csv"]
    assert not (output_dir / "docs").exists()
    assert not (output_dir / "README.md").exists()


@pytest.mark.security
@pytest.mark.api
def test_expand_targets_expands_directory_subtree(tmp_path):
    archive_path = build_sample_archive(tmp_path)
    with py7zr.SevenZipFile(archive_path) as archive:
        assert archive.expand_targets(targets=["docs"], recursive=True) == [
            "docs",
            "docs/guide.txt",
            "docs/private.txt",
        ]
        assert archive.expand_targets(targets=["docs/"], recursive=True) == [
            "docs",
            "docs/guide.txt",
            "docs/private.txt",
        ]
        assert archive.expand_targets(targets=["README.md"]) == ["README.md"]
        assert archive.expand_targets() == ARCHIVE_ORDER


@pytest.mark.security
@pytest.mark.api
def test_approval_full_directory_preview_records_writers_and_content(tmp_path):
    archive_path = build_sample_archive(tmp_path)
    factory = RecordingFactory()
    gate_calls: list[list[str]] = []
    create_count_at_gate: list[int] = []

    def approve_all(names: list[str]) -> bool:
        gate_calls.append(list(names))
        create_count_at_gate.append(len(factory.created))
        return True

    with py7zr.SevenZipFile(archive_path) as archive:
        archive.extract(targets=["docs"], recursive=True, approval=approve_all, factory=factory)

    # The gate sees the final expanded writer set, and no writer exists yet.
    assert gate_calls == [DOC_WRITABLE]
    assert create_count_at_gate == [0]
    assert factory.created == DOC_WRITABLE
    assert factory.close_order == DOC_WRITABLE
    for name in DOC_WRITABLE:
        assert factory.products[name].read() == ALL_FILES[name].encode()
        assert factory.products[name].closed


@pytest.mark.security
@pytest.mark.api
def test_approval_partial_directory_denial_never_opens_withheld_writer(tmp_path):
    archive_path = build_sample_archive(tmp_path)
    factory = RecordingFactory()

    with py7zr.SevenZipFile(archive_path) as archive:
        archive.extract(
            targets=["docs"],
            recursive=True,
            approval=lambda names: ["docs/guide.txt"],
            factory=factory,
        )
        guide = next(member for member in archive.files if member.filename == "docs/guide.txt")
        private = next(member for member in archive.files if member.filename == "docs/private.txt")
        assert isinstance(archive.worker.target_filepath[guide.id], py7zr.io.MemIO)
        assert archive.worker.target_filepath[private.id] is None

    # The approved member gets exactly one writer; the withheld member gets none.
    assert factory.created == ["docs/guide.txt"]
    assert set(factory.products) == {"docs/guide.txt"}
    assert factory.products["docs/guide.txt"].read() == DOC_MEMBERS["docs/guide.txt"].encode()


@pytest.mark.security
@pytest.mark.api
def test_approval_allowlist_names_outside_expansion_are_ignored(tmp_path):
    archive_path = build_sample_archive(tmp_path)
    factory = RecordingFactory()
    with py7zr.SevenZipFile(archive_path) as archive:
        archive.extract(
            targets=["docs"],
            recursive=True,
            approval=lambda names: ["docs/guide.txt", "docs/does-not-exist.txt"],
            factory=factory,
        )
    assert factory.created == ["docs/guide.txt"]


@pytest.mark.security
@pytest.mark.api
def test_approval_full_rejection_leaves_pristine_state_and_single_file_works(tmp_path):
    archive_path = build_sample_archive(tmp_path)
    factory = RecordingFactory()
    output_dir = tmp_path / "rejected-output"

    with py7zr.SevenZipFile(archive_path) as archive:
        with pytest.raises(ApprovalDenied) as exc_info:
            archive.extract(
                path=output_dir,
                targets=["docs"],
                recursive=True,
                approval=lambda names: False,
                factory=factory,
            )
        error = exc_info.value
        assert error.expanded == DOC_WRITABLE
        assert error.denied == DOC_WRITABLE
        assert error.requested_targets == ["docs"]

        # No writer was opened and no output directory was created.
        assert factory.created == []
        assert factory.products == {}
        assert not output_dir.exists()

        # The catalog is unchanged and the same open archive still serves a
        # normal single-file preview.
        assert archive.namelist() == ARCHIVE_ORDER
        follow_factory = RecordingFactory()
        archive.extract(targets=["README.md"], factory=follow_factory)

    assert follow_factory.created == ["README.md"]
    assert follow_factory.products["README.md"].read() == ROOT_MEMBERS["README.md"].encode()


@pytest.mark.security
@pytest.mark.api
def test_approval_empty_allowlist_is_full_denial(tmp_path):
    archive_path = build_sample_archive(tmp_path)
    factory = RecordingFactory()
    with py7zr.SevenZipFile(archive_path) as archive:
        with pytest.raises(ApprovalDenied):
            archive.extract(
                targets=["docs"],
                recursive=True,
                approval=lambda names: set(),
                factory=factory,
            )
    assert factory.created == []


@pytest.mark.security
@pytest.mark.api
def test_approval_invalid_gate_contract_raises_type_error(tmp_path):
    archive_path = build_sample_archive(tmp_path)
    with py7zr.SevenZipFile(archive_path) as archive:
        with pytest.raises(TypeError, match="approval must be a callable"):
            archive.extract(targets=["README.md"], approval="reviewer")
        with pytest.raises(TypeError, match="return True, False, or a collection"):
            archive.extract(targets=["README.md"], approval=lambda names: 42)
        # The archive remains usable after the argument errors.
        factory = RecordingFactory()
        archive.extract(targets=["README.md"], factory=factory)
        assert factory.created == ["README.md"]


@pytest.mark.security
@pytest.mark.api
def test_partial_approval_disk_extraction_creates_only_approved_files(tmp_path):
    archive_path = build_sample_archive(tmp_path)
    output_dir = tmp_path / "disk-approved"
    with py7zr.SevenZipFile(archive_path) as archive:
        archive.extract(
            path=output_dir,
            targets=["docs"],
            recursive=True,
            approval=lambda names: {"docs/guide.txt"},
        )
    assert (output_dir / "docs" / "guide.txt").read_text(encoding="utf-8") == DOC_MEMBERS["docs/guide.txt"]
    assert not (output_dir / "docs" / "private.txt").exists()


@pytest.mark.security
@pytest.mark.api
def test_approval_on_extractall_covers_every_writable_member(tmp_path):
    archive_path = build_sample_archive(tmp_path)
    factory = RecordingFactory()
    seen: list[list[str]] = []
    with py7zr.SevenZipFile(archive_path) as archive:
        archive.extractall(approval=lambda names: seen.append(list(names)) or True, factory=factory)
    assert seen == [[*ROOT_MEMBERS.keys(), *DOC_MEMBERS.keys()]]
    assert sorted(factory.created) == sorted(ALL_FILES.keys())
    for name, content in ALL_FILES.items():
        assert factory.products[name].read() == content.encode()


@pytest.mark.security
@pytest.mark.api
def test_directory_recursive_selection_without_approval_unchanged(tmp_path):
    archive_path = build_sample_archive(tmp_path)
    factory = RecordingFactory()
    with py7zr.SevenZipFile(archive_path) as archive:
        archive.extract(targets=["docs"], recursive=True, factory=factory)
    assert sorted(factory.created) == sorted(DOC_WRITABLE)
    assert factory.products["docs/guide.txt"].read() == DOC_MEMBERS["docs/guide.txt"].encode()
