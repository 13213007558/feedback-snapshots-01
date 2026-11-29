"""Security regressions for selective extraction progress.

Reading a selected member of a solid 7z block forces the decompressor to pass
through neighboring, non-selected members. Those traversals must never appear
on the public progress channel (no names, no sizes), while a privileged
diagnostic channel may record anonymized evidence.
"""

import pathlib

import pytest

import py7zr
from py7zr.callbacks import DiagnosticCallback, ExtractCallback

SECRET_NAME = "secret_neighbor_record.txt"
SECRET_BODY = b"TOPSECRET-NEIGHBOR-CONTENT" * 16
MEMBERS = {
    "public/alpha.txt": b"alpha content " * 64,
    SECRET_NAME: SECRET_BODY,
    "public/gamma.txt": b"gamma content " * 32,
    "public/delta.txt": b"delta content " * 16,
}
ALLOWED = ["public/alpha.txt", "public/gamma.txt"]


class RecordingCallback(ExtractCallback):
    def __init__(self):
        self.starts: list[tuple[str, str]] = []
        self.updates: list[str] = []
        self.ends: list[tuple[str, str]] = []
        self.preparation = 0
        self.postprocess = 0
        self.warnings: list[str] = []

    def report_start_preparation(self):
        self.preparation += 1

    def report_start(self, processing_file_path, processing_bytes):
        self.starts.append((processing_file_path, processing_bytes))

    def report_update(self, decompressed_bytes):
        self.updates.append(decompressed_bytes)

    def report_end(self, processing_file_path, wrote_bytes):
        self.ends.append((processing_file_path, wrote_bytes))

    def report_warning(self, message):
        self.warnings.append(message)

    def report_postprocess(self):
        self.postprocess += 1

    @property
    def names(self) -> set[str]:
        return {name for name, _ in self.starts} | {name for name, _ in self.ends}

    @property
    def blob(self) -> str:
        return repr((self.starts, self.ends, self.warnings))


class RecordingDiagnostics(DiagnosticCallback):
    def __init__(self):
        self.traversals: list[tuple[int, int]] = []
        self.blocks: list[tuple[int, int]] = []

    def report_solid_traversal(self, folder_index, member_index):
        self.traversals.append((folder_index, member_index))

    def report_solid_block(self, folder_index, traversed):
        self.blocks.append((folder_index, traversed))


def _build_solid_archive(target: pathlib.Path) -> pathlib.Path:
    with py7zr.SevenZipFile(target, mode="w") as archive:
        for name, body in MEMBERS.items():
            source = target.parent / "src" / name
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_bytes(body)
            archive.write(source, arcname=name)
    with py7zr.SevenZipFile(target, mode="r") as archive:
        assert archive._is_solid()
    return target


@pytest.mark.security
def test_public_progress_hides_nonselected_solid_members(tmp_path):
    archive_path = _build_solid_archive(tmp_path / "bundle.7z")
    callback = RecordingCallback()
    with py7zr.SevenZipFile(archive_path, mode="r") as archive:
        archive.extract(path=tmp_path / "out", targets=ALLOWED, callback=callback)

    assert callback.names == set(ALLOWED)
    # No neighbor name, size or content marker leaks through the public channel.
    assert SECRET_NAME not in callback.blob
    assert "delta.txt" not in callback.blob
    assert str(len(SECRET_BODY)) not in callback.blob
    # Public end events carry only the selected members' own output sizes.
    assert {name for name, _ in callback.ends} == set(ALLOWED)
    assert callback.preparation == 1 and callback.postprocess == 1


@pytest.mark.security
def test_selected_files_are_fully_written_and_verified(tmp_path):
    archive_path = _build_solid_archive(tmp_path / "bundle.7z")
    out = tmp_path / "out"
    with py7zr.SevenZipFile(archive_path, mode="r") as archive:
        archive.extract(path=out, targets=ALLOWED)

    on_disk = sorted(str(p.relative_to(out)) for p in out.rglob("*") if p.is_file())
    assert on_disk == sorted(ALLOWED)
    for name in ALLOWED:
        assert (out / name).read_bytes() == MEMBERS[name]
    # Neighbors traversed inside the solid block are not restored.
    assert not (out / SECRET_NAME).exists()
    assert not (out / "public/delta.txt").exists()


@pytest.mark.security
def test_diagnostic_channel_is_anonymized(tmp_path):
    archive_path = _build_solid_archive(tmp_path / "bundle.7z")
    callback = RecordingCallback()
    diagnostic = RecordingDiagnostics()
    with py7zr.SevenZipFile(archive_path, mode="r") as archive:
        archive.extract(
            path=tmp_path / "out",
            targets=ALLOWED,
            callback=callback,
            diagnostic=diagnostic,
        )

    # Privileged channel confirms solid traversal happened...
    assert diagnostic.traversals, "solid block traversal should be observable to diagnostics"
    assert sum(count for _, count in diagnostic.blocks) == len(diagnostic.traversals)
    # ...but only via opaque indices: every payload element is an int.
    for folder_index, member_index in diagnostic.traversals:
        assert isinstance(folder_index, int) and isinstance(member_index, int)
    # Public channel still shows nothing about the traversed members.
    assert callback.names == set(ALLOWED)


@pytest.mark.security
def test_extractall_reports_every_member(tmp_path):
    # No allow-list: the public channel keeps its historical full coverage.
    archive_path = _build_solid_archive(tmp_path / "bundle.7z")
    callback = RecordingCallback()
    with py7zr.SevenZipFile(archive_path, mode="r") as archive:
        archive.extractall(path=tmp_path / "out", callback=callback)

    assert callback.names == set(MEMBERS)
    assert len(callback.ends) == len(MEMBERS)


@pytest.mark.security
def test_invalid_diagnostic_callback_rejected(tmp_path):
    archive_path = _build_solid_archive(tmp_path / "bundle.7z")
    with py7zr.SevenZipFile(archive_path, mode="r") as archive:
        with pytest.raises(ValueError):
            archive.extract(path=tmp_path / "out", targets=ALLOWED, diagnostic=object())
