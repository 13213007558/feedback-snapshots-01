"""Member evidence for multi-volume archives.
"""

import json
from pathlib import Path

import pytest

import rarfile
from rarfile import evidence
from rarfile.bits import RAR_M0


def stage(tmp_path: Path, stem: str, volumes: tuple[str, ...]) -> Path:
    """Copy the requested volumes into a private directory."""
    for vol in volumes:
        src = Path("test/files") / f"{stem}.{vol}"
        (tmp_path / src.name).write_bytes(src.read_bytes())
    return tmp_path / f"{stem}.{volumes[0]}"


def by_name(ev: dict[str, object]) -> dict[str, dict[str, object]]:
    members = ev["members"]
    assert isinstance(members, list)
    return {m["name"]: m for m in members}


@pytest.mark.parametrize("stem", ["rar3-vols", "rar5-vols"])
def test_complete_set(tmp_path: Path, stem: str) -> None:
    src = stage(tmp_path, stem, ("part1.rar", "part2.rar", "part3.rar"))
    ev = rarfile.build_evidence(str(src))
    summary = ev["summary"]
    assert summary["volume_set_complete"] is True
    assert summary["missing_volumes"] == []
    assert summary["volume_order"] == [
        str(tmp_path / f"{stem}.part1.rar"),
        str(tmp_path / f"{stem}.part2.rar"),
        str(tmp_path / f"{stem}.part3.rar"),
    ]
    members = by_name(ev)
    assert set(members) == {"vols/bigfile.txt", "vols/smallfile.txt"}
    big = members["vols/bigfile.txt"]
    assert big["status"] == "complete"
    assert big["cross_volume"] is True
    assert big["independently_verified"] is True
    assert big["readable_basis"] == "crc32_verified"
    assert big["observed_data_size"] == big["declared_size"] == 205000
    assert [s["volume_index"] for s in big["segments"]] == [0, 1, 2]
    assert summary["members_verified"] == ["vols/bigfile.txt", "vols/smallfile.txt"]


@pytest.mark.parametrize("stem", ["rar3-vols", "rar5-vols"])
@pytest.mark.parametrize(
    ("keep", "missing"),
    [
        (("part1.rar",), "part2.rar"),
        (("part1.rar", "part2.rar"), "part3.rar"),
    ],
)
def test_missing_volume_waits_for_exact_file(tmp_path: Path, stem: str,
                                             keep: tuple[str, ...], missing: str) -> None:
    src = stage(tmp_path, stem, keep)
    ev = rarfile.build_evidence(str(src))
    summary = ev["summary"]
    assert summary["volume_set_complete"] is False
    assert summary["missing_volumes"] == [str(tmp_path / f"{stem}.{missing}")]
    assert summary["members_complete"] == []
    assert summary["members_readable"] == []

    member = by_name(ev)["vols/bigfile.txt"]
    assert member["status"] == "awaiting_volume"
    assert member["complete"] is False
    assert member["readable"] is False
    assert member["waiting_for"] == str(tmp_path / f"{stem}.{missing}")
    assert member["missing_volumes"] == [str(tmp_path / f"{stem}.{missing}")]
    assert member["observed_data_size"] < member["declared_size"]
    assert len(member["segments"]) == len(keep)

    awaiting = summary["awaiting_volumes"]
    assert [a["name"] for a in awaiting] == ["vols/bigfile.txt"]
    assert awaiting[0]["segments_seen"] == len(keep)


@pytest.mark.parametrize("stem", ["rar3-vols", "rar5-vols"])
def test_missing_middle_volume_stops_at_gap(tmp_path: Path, stem: str) -> None:
    stage(tmp_path, stem, ("part1.rar", "part3.rar"))
    ev = rarfile.build_evidence(str(tmp_path / f"{stem}.part1.rar"))
    summary = ev["summary"]
    assert summary["volume_set_complete"] is False
    assert summary["missing_volumes"] == [str(tmp_path / f"{stem}.part2.rar")]
    member = by_name(ev)["vols/bigfile.txt"]
    assert member["status"] == "awaiting_volume"
    expected_size = 102310 if stem == "rar3-vols" else 98489
    assert member["observed_data_size"] == expected_size
    # part3 was never opened, so the later member must not be guessed.
    assert "vols/smallfile.txt" not in by_name(ev)


def test_middle_start_is_not_claimed_complete() -> None:
    with pytest.raises(rarfile.NeedFirstVolume):
        rarfile.RarFile("test/files/rar3-vols.part2.rar").parse_complete()
    ev = rarfile.build_evidence("test/files/rar3-vols.part2.rar")
    assert ev["archive"]["volume_set_complete"] is False
    assert ev["summary"]["members_complete"] == []
    assert ev["summary"]["unknown_earlier_volumes"] is True
    assert ev["volumes"][0]["status"] == "partial_start"


def test_part_only_member_is_partial_start() -> None:
    ev = rarfile.build_evidence("test/files/rar3-vols.part2.rar", part_only=True)
    assert ev["summary"]["volume_set_complete"] is False
    member = by_name(ev)["vols/bigfile.txt"]
    assert member["status"] == "partial_start"
    assert member["complete"] is False
    assert member["readable"] is False


def test_evidence_is_json_and_independently_verifiable(tmp_path: Path) -> None:
    src = stage(tmp_path, "rar3-vols", ("part1.rar", "part2.rar", "part3.rar"))
    ev = rarfile.build_evidence(str(src))
    loaded = json.loads(rarfile.dumps_evidence(ev))
    res = rarfile.verify_evidence(loaded, volume_dir=tmp_path)
    assert res["ok"] is True
    assert res["complete_set"] is True
    assert res["awaiting_volumes"] == []

    # Relocated volumes are found by basename.
    other = tmp_path / "moved"
    other.mkdir()
    for vol in ("part1.rar", "part2.rar", "part3.rar"):
        (other / f"rar3-vols.{vol}").write_bytes(
            (tmp_path / f"rar3-vols.{vol}").read_bytes())
    assert rarfile.verify_evidence(loaded, volume_dir=other)["ok"] is True


def test_verify_never_upgrades_missing_volume(tmp_path: Path) -> None:
    src = stage(tmp_path, "rar5-vols", ("part1.rar", "part2.rar"))
    ev = rarfile.build_evidence(str(src))
    res = rarfile.verify_evidence(ev, volume_dir=tmp_path)
    assert res["complete_set"] is False
    assert [a["name"] for a in res["awaiting_volumes"]] == ["vols/bigfile.txt"]
    assert res["members"][0]["ok"] is None


def test_verify_detects_corruption(tmp_path: Path) -> None:
    src = stage(tmp_path, "rar5-vols", ("part1.rar", "part2.rar", "part3.rar"))
    ev = rarfile.build_evidence(str(src))
    assert rarfile.verify_evidence(ev, volume_dir=tmp_path)["ok"] is True

    vol = tmp_path / "rar5-vols.part2.rar"
    data = bytearray(vol.read_bytes())
    data[200] ^= 0xFF
    vol.write_bytes(bytes(data))

    res = rarfile.verify_evidence(ev, volume_dir=tmp_path)
    assert res["ok"] is False
    bad = [m for m in res["members"] if m["ok"] is False]
    assert [m["name"] for m in bad] == ["vols/bigfile.txt"]


def test_corrupt_data_is_not_readable(tmp_path: Path) -> None:
    src = stage(tmp_path, "rar5-vols", ("part1.rar", "part2.rar", "part3.rar"))
    vol = tmp_path / "rar5-vols.part2.rar"
    data = bytearray(vol.read_bytes())
    data[200] ^= 0xFF
    vol.write_bytes(bytes(data))

    ev = rarfile.build_evidence(str(src))
    member = by_name(ev)["vols/bigfile.txt"]
    assert member["status"] == "complete"
    assert member["verification"]["ok"] is False
    assert member["readable"] is False
    assert ev["summary"]["verification_failed"] == ["vols/bigfile.txt"]


def test_no_verify_keeps_bytes_available() -> None:
    ev = rarfile.build_evidence("test/files/rar3-vols.part1.rar", verify=False)
    member = by_name(ev)["vols/bigfile.txt"]
    assert member["status"] == "complete"
    assert member["verification"]["reason"] == "verification disabled"
    assert "data_crc32" not in member["segments"][0]


def test_compressed_member_is_reported_unverified() -> None:
    ev = rarfile.build_evidence("test/files/rar3-solid.rar")
    members = ev["members"]
    assert members
    for member in members:
        if member["compress_type"] == RAR_M0:
            continue
        assert member["independently_verified"] is False
        assert member["verification"]["reason"] == "compressed_data"
        assert member["readable"] is True


def test_encrypted_headers_are_not_called_complete() -> None:
    ev = rarfile.build_evidence("test/files/rar5-hpsw.rar")
    assert ev["archive"]["needs_password"] is True
    assert ev["summary"]["volume_set_complete"] is False
    assert ev["summary"]["incomplete_reason"] == "password_required"


def test_blake2sp_stored_member_is_verified() -> None:
    ev = rarfile.build_evidence("test/files/rar5-blake.rar")
    members = by_name(ev)
    stored = members["stest2.txt"]
    assert stored["verification"]["method"] == "blake2sp"
    assert stored["verification"]["ok"] is True
    assert stored["independently_verified"] is True
    assert rarfile.verify_evidence(ev)["ok"] is True


def test_unknown_next_volume_for_file_object() -> None:
    import io
    data = Path("test/files/rar3-vols.part1.rar").read_bytes()
    ev = rarfile.build_evidence(io.BytesIO(data))
    assert ev["summary"]["volume_set_complete"] is False
    assert ev["summary"]["incomplete_reason"] == "missing_volume_unnamed"
    member = by_name(ev)["vols/bigfile.txt"]
    assert member["status"] == "awaiting_volume"
    assert member["missing_volumes"] == []
    assert member["waiting_for"].startswith("next volume (name unknown")


def test_cli_evidence(capsys: pytest.CaptureFixture[str]) -> None:
    from rarfile.cli import main
    main(["-E", "test/files/rar3-vols.part1.rar"])
    out = capsys.readouterr().out
    ev = json.loads(out)
    assert ev["schema"] == "rarfile.evidence"
    assert ev["summary"]["members_verified"] == [
        "vols/bigfile.txt", "vols/smallfile.txt",
    ]


def test_evidence_version_guard() -> None:
    with pytest.raises(ValueError):
        rarfile.verify_evidence({"schema": "other", "version": evidence.EVIDENCE_VERSION})
    with pytest.raises(ValueError):
        rarfile.verify_evidence({"schema": "rarfile.evidence", "version": 999})
