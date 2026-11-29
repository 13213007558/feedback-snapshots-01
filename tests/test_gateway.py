"""Offline, subprocess-free tests for the per-job approval gateway.

The same process simulates two consecutive jobs:

* job A (normal archive) is allowed to use bsdtar;
* job B (the later approval) has the approval withdrawn, while the tool stays
  "installed" so probes keep succeeding -- proving detection alone never
  authorizes a launch.

All external processes are replaced by :class:`RecordingPopenFactory` doubles;
no real unpacker binary is executed.
"""

from __future__ import annotations

import os

import pytest
import rarfile
from rarfile.bits import RAR_M0
from rarfile.errors import RarCannotExec, PasswordRequired

from rar_gateway import (
    GovernedArchive,
    JobPolicy,
    RecordingPopenFactory,
    ToolGate,
    classify_member,
)

FILES = os.path.join(os.path.dirname(__file__), "..", "test", "files")

RAR3_SUBDIRS = os.path.join(FILES, "rar3-subdirs.rar")
RAR5_SUBDIRS = os.path.join(FILES, "rar5-subdirs.rar")
RAR2_COMPRESSED = os.path.join(FILES, "rar2-unix-owner.rar")
RAR5_PSW = os.path.join(FILES, "rar5-psw.rar")

STORED_RAR3 = "sub/dir1/file1.txt"
STORED_RAR5 = "sub/dir1/file1.txt"
COMPRESSED_MEMBER = "file.txt"

PROBE_BANNER = {
    "bsdtar": b"bsdtar 3.5.3 - libarchive 3.7.4 (stub)\n",
    "unrar": b"UNRAR 6.20 stub\n",
}


@pytest.fixture()
def gate():
    factory = RecordingPopenFactory(probe_output=PROBE_BANNER)
    gate = ToolGate(factory).install()
    yield gate, factory
    gate.uninstall()


def test_classification_matches_rarfile_open_predicate():
    # directory, stored regular file, and compressed/encrypted members
    rf = rarfile.RarFile(RAR5_PSW)
    kinds = {i.filename: classify_member(i) for i in rf.infolist()}
    assert all(k == "external" for k in kinds.values())

    rf3 = rarfile.RarFile(RAR3_SUBDIRS)
    seen = {classify_member(i) for i in rf3.infolist()}
    assert "directory" in seen and "direct" in seen

    # an encrypted but stored member must still count as external
    encrypted_stored = next(
        i for i in rf.infolist()
        if i.compress_type == RAR_M0 and i.needs_password()
    )
    assert classify_member(encrypted_stored) == "external"


def test_directory_listing_available_without_any_external_tool(gate):
    _gate, factory = gate
    # detectable set empty: nothing is installed, yet header parsing must work
    policy = JobPolicy.create("listing-only", approved_tools=(), detectable_tools=())
    with gate[0].activate(policy):
        archive = GovernedArchive(RAR3_SUBDIRS)
        names = archive.namelist()
        views = archive.list_members()

    assert "sub/dir1/" in names
    assert any(v.kind == "directory" for v in views)
    assert any(v.kind == "direct" for v in views)
    # no probe was even needed just to read the parsed directory
    assert factory.call_count() == 0
    assert policy.spawn_count() == 0


def test_two_direct_members_read_via_pure_python_with_zero_spawns(gate):
    _gate, factory = gate
    policy = JobPolicy.create(
        "stored-read", approved_tools=(), detectable_tools=()
    )
    with gate[0].activate(policy):
        archive = GovernedArchive(RAR3_SUBDIRS)
        views = [v for v in archive.list_members() if v.kind == "direct"]
        assert len(views) >= 2
        payloads = {v.filename: archive.read(v.filename) for v in views}

    # both stored members return real, non-empty bytes and never launch a process
    assert len(payloads) >= 2
    assert all(data for data in payloads.values())
    assert factory.call_count("spawn") == 0
    assert policy.spawn_count() == 0
    assert policy.denied_spawns() == []


@pytest.mark.parametrize(
    ("archive_path", "member"),
    [(RAR3_SUBDIRS, STORED_RAR3), (RAR5_SUBDIRS, STORED_RAR5)],
)
def test_direct_member_path_for_rar3_and_rar5(gate, archive_path, member):
    _gate, factory = gate
    policy = JobPolicy.create("direct", approved_tools=(), detectable_tools=())
    with gate[0].activate(policy):
        archive = GovernedArchive(archive_path)
        assert archive.member_kind(member) == "direct"
        data = archive.read(member)

    assert data == b"file1\n"
    # DirectReader touches only the archive file itself, never custom_popen
    assert factory.calls == []
    assert policy.spawn_count() == 0


def test_approved_job_can_launch_external_tool_for_compressed_member(gate):
    _gate, factory = gate
    policy = JobPolicy.create(
        "job-A-normal", approved_tools={"bsdtar"}, detectable_tools={"bsdtar"}
    )
    with gate[0].activate(policy):
        archive = GovernedArchive(RAR2_COMPRESSED, crc_check=False)
        assert archive.member_kind(COMPRESSED_MEMBER) == "external"
        data = archive.read(COMPRESSED_MEMBER)

    member_size = archive._rf.getinfo(COMPRESSED_MEMBER).file_size
    assert data == factory.extraction_payload[:member_size]
    # one probe to confirm the tool, exactly one approved extraction spawn
    assert [e.kind for e in policy.probes()].count("probe") >= 1
    assert policy.spawn_count("bsdtar") == 1
    assert factory.call_count("spawn") == 1
    spawn = policy.spawns()[0]
    assert spawn.allowed and spawn.tool == "bsdtar" and spawn.job_id == "job-A-normal"


def test_approval_withdrawn_blocks_launch_despite_successful_probe(gate):
    _gate, factory = gate

    # First job: tool selected and used, leaving historical evidence behind.
    job_a = JobPolicy.create(
        "job-A-normal", approved_tools={"bsdtar"}, detectable_tools={"bsdtar"}
    )
    with gate[0].activate(job_a):
        GovernedArchive(RAR2_COMPRESSED, crc_check=False).read(COMPRESSED_MEMBER)
    assert job_a.spawn_count("bsdtar") == 1

    # Second job in the SAME process: probe still works (tool installed),
    # but the current approval no longer includes bsdtar.
    job_b = JobPolicy.create(
        "job-B-tightened", approved_tools=frozenset(), detectable_tools={"bsdtar"}
    )
    with gate[0].activate(job_b):
        archive = GovernedArchive(RAR2_COMPRESSED, crc_check=False)
        with pytest.raises(RarCannotExec, match="not approved"):
            archive.read(COMPRESSED_MEMBER)

    # The successful historical spawn belongs to A only.
    assert job_b.spawn_count() == 0
    assert len(job_b.denied_spawns()) == 1
    denied = job_b.denied_spawns()[0]
    assert denied.tool == "bsdtar" and denied.job_id == "job-B-tightened"
    # Probe succeeded under B, yet no B extraction process was ever created.
    assert any(e.allowed for e in job_b.probes() if e.tool == "bsdtar")
    assert factory.call_count("spawn") == 1  # only job A's launch is real


def test_probe_success_does_not_grant_spawn_permission(gate):
    _gate, factory = gate
    # detectable but not approved
    policy = JobPolicy.create(
        "detect-only", approved_tools=frozenset(), detectable_tools={"bsdtar"}
    )
    with gate[0].activate(policy):
        with pytest.raises(RarCannotExec, match="not approved"):
            GovernedArchive(RAR2_COMPRESSED, crc_check=False).read(COMPRESSED_MEMBER)

    assert policy.probes(), "a probe should have recorded the installed tool"
    assert policy.spawn_count() == 0
    assert policy.denied_spawns(), "the spawn attempt must be denied and logged"
    # the factory never built an extraction process for this job
    assert all(c.purpose != "spawn" for c in factory.calls)


def test_preferred_tool_unavailable_falls_back_within_approved_set(gate):
    _gate, factory = gate
    # rarfile probes in priority order unrar -> unar -> 7z -> bsdtar.
    # Here the preferred unrar is temporarily unavailable; bsdtar is detectable,
    # and both are approved, so selection falls through to bsdtar.
    policy = JobPolicy.create(
        "fallback",
        approved_tools={"bsdtar", "unrar"},
        detectable_tools={"bsdtar"},
    )
    with gate[0].activate(policy):
        archive = GovernedArchive(RAR2_COMPRESSED, crc_check=False)
        data = archive.read(COMPRESSED_MEMBER)

    member_size = archive._rf.getinfo(COMPRESSED_MEMBER).file_size
    assert data == factory.extraction_payload[:member_size]
    probe_tools = [e.tool for e in policy.probes()]
    assert "unrar" in probe_tools  # preferred tool attempted, found unavailable
    assert policy.spawn_count("bsdtar") == 1
    assert policy.spawn_count("unrar") == 0
    # fallback tool itself must be approved, not merely installed
    assert policy.spawns()[0].allowed


def test_fallback_to_unapproved_tool_is_refused(gate):
    _gate, _factory = gate
    # unrar (preferred) down; bsdtar installed but this job never approved it
    policy = JobPolicy.create(
        "no-fallback-approval",
        approved_tools={"unrar"},
        detectable_tools={"bsdtar"},
    )
    with gate[0].activate(policy):
        with pytest.raises(RarCannotExec):
            GovernedArchive(RAR2_COMPRESSED, crc_check=False).read(COMPRESSED_MEMBER)
    assert policy.spawn_count() == 0
    assert len(policy.denied_spawns()) == 1


def test_encrypted_member_raises_password_required_before_any_spawn(gate):
    _gate, factory = gate
    policy = JobPolicy.create(
        "encrypted", approved_tools={"bsdtar"}, detectable_tools={"bsdtar"}
    )
    with gate[0].activate(policy):
        archive = GovernedArchive(RAR5_PSW, crc_check=False)
        first = archive.namelist()[0]
        with pytest.raises(PasswordRequired):
            archive.read(first)
    # rarfile refuses at the public entry before reaching custom_popen
    assert factory.call_count("spawn") == 0


def test_no_active_job_refuses_any_external_launch(gate):
    tool_gate, factory = gate
    # gate installed but no job activated: a direct extraction launch is refused
    with pytest.raises(RarCannotExec, match="No active job"):
        tool_gate._guarded_popen(("bsdtar", "-x", "--to-stdout", "-f", "x.rar"))

    # end-to-end read likewise never starts a process (probes are denied first)
    with pytest.raises(RarCannotExec):
        GovernedArchive(RAR2_COMPRESSED, crc_check=False).read(COMPRESSED_MEMBER)
    assert factory.call_count("spawn") == 0


def test_events_are_partitioned_by_job_and_observability_kind(gate):
    _gate, factory = gate
    job_a = JobPolicy.create(
        "job-A-normal", approved_tools={"bsdtar"}, detectable_tools={"bsdtar"}
    )
    job_b = JobPolicy.create(
        "job-B-tightened", approved_tools=frozenset(), detectable_tools={"bsdtar"}
    )
    with gate[0].activate(job_a):
        GovernedArchive(RAR2_COMPRESSED, crc_check=False).read(COMPRESSED_MEMBER)
    with gate[0].activate(job_b):
        with pytest.raises(RarCannotExec):
            GovernedArchive(RAR2_COMPRESSED, crc_check=False).read(COMPRESSED_MEMBER)

    # current-job observations: B has a successful probe but zero spawns
    assert job_b.spawn_count() == 0
    assert any(e.allowed for e in job_b.probes())
    # historical-only observation: the only real spawn is owned by A
    assert factory.call_count("spawn") == 1
    assert job_a.spawns()[0].job_id == "job-A-normal"
    assert all(e.job_id != "job-A-normal" for e in job_b.events)
