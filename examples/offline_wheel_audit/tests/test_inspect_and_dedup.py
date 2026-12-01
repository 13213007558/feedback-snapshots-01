from __future__ import annotations

import io
import zipfile
from pathlib import Path

from offline_wheel_audit.dedup import Action, decide_dedup
from offline_wheel_audit.inspect import inspect_archive
from offline_wheel_audit.records import parse_artifact


def _wheel(path: Path, metadata_tags: list[str], payload: bytes = b"x\n") -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("pkg/__init__.py", payload)
        archive.writestr(
            "pkg-1.0.dist-info/WHEEL",
            "Wheel-Version: 1.0\n" + "".join(f"Tag: {t}\n" for t in metadata_tags),
        )
    path.write_bytes(buffer.getvalue())


def _records(work_dir: Path, name: str, files: dict[str, bytes | None]):
    records = []
    for dir_name, data in files.items():
        directory = work_dir / dir_name
        directory.mkdir(parents=True, exist_ok=True)
        if data is not None:
            (directory / name).write_bytes(data)
        records.append(parse_artifact(str(directory), name))
    return records


def _decision(work_dir: Path, name: str, files: dict[str, bytes | None]):
    records = _records(work_dir, name, files)
    decisions = decide_dedup(records)
    target = [d for d in decisions if d.filename == name]
    assert len(target) == 1
    return target[0]


def test_identical_bytes_merge_safe(work_dir):
    _wheel(work_dir / "tmp.whl", ["py3-none-any"])
    blob = (work_dir / "tmp.whl").read_bytes()
    decision = _decision(
        work_dir,
        "pkg-1.0-py3-none-any.whl",
        {"a": blob, "b": blob},
    )
    assert decision.action is Action.MERGE_SAFE


def test_same_name_different_bytes_kept_separate(work_dir):
    _wheel(work_dir / "first.whl", ["py3-none-any"], payload=b"one\n")
    _wheel(work_dir / "second.whl", ["py3-none-any"], payload=b"two\n")
    decision = _decision(
        work_dir,
        "pkg-1.0-py3-none-any.whl",
        {
            "a": (work_dir / "first.whl").read_bytes(),
            "b": (work_dir / "second.whl").read_bytes(),
        },
    )
    assert decision.action is Action.KEEP_SEPARATE
    assert "SHA-256 differs" in decision.rationale


def test_filename_metadata_mismatch_is_caught_only_by_inspection(work_dir):
    name = "pkg-1.0-cp312-cp312-manylinux_2_17_x86_64.whl"
    honest = work_dir / "honest.whl"
    lying = work_dir / "lying.whl"
    _wheel(honest, ["cp312-cp312-manylinux_2_17_x86_64"])
    _wheel(lying, ["cp312-cp312-macosx_11_0_arm64"])
    decision = _decision(
        work_dir,
        name,
        {"a": honest.read_bytes(), "b": lying.read_bytes()},
    )
    assert decision.action is Action.KEEP_SEPARATE
    bad = [
        info
        for info in decision.inspections.values()
        if info.tags_agree_with_filename is False
    ]
    assert bad, "the metadata-vs-filename lie must be detected"

    # The same two names are indistinguishable at the file-name layer.
    name_only = [parse_artifact(str(work_dir / d), name) for d in ("a", "b")]
    assert name_only[0].tags == name_only[1].tags


def test_missing_original_file_requires_bytes(work_dir):
    honest = work_dir / "honest.whl"
    _wheel(honest, ["py3-none-any"])
    decision = _decision(
        work_dir,
        "pkg-1.0-py3-none-any.whl",
        {"a": honest.read_bytes(), "b": None},
    )
    assert decision.action is Action.NEED_BYTES


def test_inspect_archive_reports_hash_and_tag_agreement(work_dir):
    wheel = work_dir / "pkg-1.0-py3-none-any.whl"
    _wheel(wheel, ["py3-none-any"])
    record = parse_artifact(str(work_dir), wheel.name)
    info = inspect_archive(record)
    assert info.readable_archive
    assert len(info.sha256) == 64
    assert info.tags_agree_with_filename is True
