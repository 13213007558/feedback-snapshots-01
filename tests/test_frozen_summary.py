"""
Tests for the offline frozen-event summary feature (Evtx.summary).

The main acceptance scenario mirrors the review workflow in the task brief:

* two local EVTX logs both contain event record number 1;
* the two sources are cross-read while both ``Evtx`` contexts are open;
* the first source's context is closed and its frozen summary is compared
  before vs. after closing;
* the second source is then placed at the *same path* (filename reuse) and
  opened again;
* frozen identifiers/fields stay bound to the actual source file and record
  location, and out-of-scope access always reports an explicit state.
"""

import os
import json
import mmap
import shutil
import hashlib
import dataclasses

import pytest

import Evtx.Evtx as evtx
import Evtx.summary as frozen
from Evtx.summary import (
    FieldState,
    SourceBook,
    EventPreview,
    SourceIdentity,
    FrozenEventSummary,
    FrozenSummaryError,
    SourceIdentityMismatchError,
    freeze_evtx_record,
)

SECURITY_FIXTURE = "security.evtx"
SYSMON_FIXTURE = "issue_43.evtx"
SHARED_RECORD_NUM = 1

# Explicit frozen scope for the Security log record #1.  Record #1 of
# security.evtx has an empty <EventData>, so the Data selectors are genuinely
# missing; Level/Keywords are intentionally left out of scope.
SCOPE_SECURITY = [
    "EventID",
    "Channel",
    "Computer",
    "Provider@Name",
    "TimeCreated@SystemTime",
    "Data:UtcTime",
    ("TargetUserName", "Data:TargetUserName"),
]

# Same record number in issue_43.evtx (Sysmon), whose EventData carries
# UtcTime; the shared selectors therefore resolve to different values.
SCOPE_SYSMON = [
    "EventID",
    "Channel",
    "Computer",
    "Provider@Name",
    "TimeCreated@SystemTime",
    "Data:UtcTime",
]


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _iter_live_references(value, seen=None):
    """Yield any Record/mmap objects reachable from a frozen summary graph."""
    if seen is None:
        seen = set()
    if isinstance(value, (evtx.Record, mmap.mmap)):
        yield value
        return
    if isinstance(value, (str, bytes, int, float, bool, type(None), FieldState)):
        return
    value_id = id(value)
    if value_id in seen:
        return
    seen.add(value_id)
    if isinstance(value, dict):
        children = list(value.keys()) + list(value.values())
    elif isinstance(value, (list, tuple, set, frozenset)):
        children = list(value)
    elif dataclasses.is_dataclass(value) and not isinstance(value, type):
        children = [getattr(value, field.name) for field in dataclasses.fields(value)]
    elif hasattr(value, "__dict__") and not isinstance(value, type):
        children = list(vars(value).values())
    else:
        return
    for child in children:
        yield from _iter_live_references(child, seen)


def test_selector_resolution_states():
    """The selector engine distinguishes read values, missing fields and attrs."""
    import xml.etree.ElementTree as ET

    xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System><Provider Name='Example-Provider' Guid='{abc}'></Provider>"
        "<EventID Qualifiers=''>42</EventID>"
        "<TimeCreated SystemTime='2026-01-02T03:04:05+00:00'></TimeCreated>"
        "<Channel>Example/Channel</Channel></System>"
        "<EventData>"
        "<Data Name='UserName'>alice</Data>"
        "<Data Name='Empty'></Data>"
        "</EventData></Event>"
    )
    root = ET.fromstring(xml)

    found, value, reason = frozen.resolve_field(root, "EventID")
    assert (found, value, reason) == (True, "42", None)

    found, value, _ = frozen.resolve_field(root, "Provider@Name")
    assert found and value == "Example-Provider"

    found, value, _ = frozen.resolve_field(root, "TimeCreated@SystemTime")
    assert found and value == "2026-01-02T03:04:05+00:00"

    found, value, _ = frozen.resolve_field(root, "Data:UserName")
    assert found and value == "alice"

    found, value, _ = frozen.resolve_field(root, "EventData/Data[@Name='UserName']")
    assert found and value == "alice"

    # An existing but empty element is a real read of an empty string.
    found, value, _ = frozen.resolve_field(root, "Data:Empty")
    assert found and value == ""

    # A field that does not exist is reported as not found.
    found, value, reason = frozen.resolve_field(root, "Data:Missing")
    assert not found and value is None and reason

    found, _, _ = frozen.resolve_field(root, "System/DoesNotExist")
    assert not found


def test_preview_parses_on_demand_and_freeze_requires_scope(data_path):
    """Preview stays lazy; freezing needs an explicit non-empty scope."""
    path = os.path.join(data_path, SECURITY_FIXTURE)
    with evtx.Evtx(path) as log:
        record = log.get_record(SHARED_RECORD_NUM)
        preview = EventPreview(record)
        assert preview._root is None  # nothing parsed before the first read

        snapshot = preview.read("EventID")
        assert snapshot.state == FieldState.READ
        assert snapshot.value == "4608"
        assert preview._root is not None  # rendered lazily on first access

        missing = preview.read("Data:DoesNotExist")
        assert missing.state == FieldState.MISSING

        with pytest.raises(FrozenSummaryError):
            preview.freeze([])


def test_frozen_summary_serialization_roundtrip(data_path, tmp_path):
    """A frozen summary is JSON-safe and round-trips without the repository."""
    path = os.path.join(data_path, SECURITY_FIXTURE)
    with evtx.Evtx(path) as log:
        summary = freeze_evtx_record(log, SHARED_RECORD_NUM, SCOPE_SECURITY, label="roundtrip")

    json_text = summary.to_json()
    reloaded = frozen.FrozenEventSummary.from_dict(json.loads(json_text))
    assert reloaded.to_dict() == summary.to_dict()

    json_file = tmp_path / "summary.json"
    summary.save_json(json_file)
    loaded = frozen.FrozenEventSummary.load_json(json_file)
    assert loaded.value("EventID") == "4608"
    assert loaded.field("Data:UtcTime").state == FieldState.MISSING
    # Fields never in the scope keep their explicit status after reload.
    assert loaded.field("Level").state == FieldState.UNVERIFIED
    assert loaded.source is not None and loaded.source.sha256 == _sha256(path)


def test_acceptance_cross_read_close_and_same_path_reuse(data_path, tmp_path):
    """
    Full acceptance scenario:

    two same-numbered local logs -> cross read -> close source A first ->
    compare frozen state before/after close -> reuse A's path with source B
    -> reopen from the same path -> provenance and statuses stay correct.
    """
    case_dir = tmp_path / "case"
    case_dir.mkdir()
    path_p = case_dir / "review.evtx"  # path P that will be reused
    path_q = case_dir / "other.evtx"  # the second local source

    shutil.copyfile(os.path.join(data_path, SECURITY_FIXTURE), path_p)
    shutil.copyfile(os.path.join(data_path, SYSMON_FIXTURE), path_q)

    hash_a = _sha256(path_p)
    hash_b = _sha256(path_q)
    assert hash_a != hash_b  # distinct sources despite identical record numbers

    book = SourceBook()

    # --- cross-read: both Evtx contexts open at the same time ---------------
    log_a = evtx.Evtx(str(path_p))
    log_a.__enter__()
    log_b = evtx.Evtx(str(path_q))
    log_b.__enter__()
    try:
        # On-demand preview reads still work while the context is alive.
        preview_a = EventPreview.for_evtx_record(log_a, SHARED_RECORD_NUM)
        live_level = preview_a.read("Level")
        assert live_level.state == FieldState.READ
        assert live_level.value == "0"

        summary_a = book.freeze(log_a, SHARED_RECORD_NUM, SCOPE_SECURITY, label="source-a-security")
        summary_b = book.freeze(log_b, SHARED_RECORD_NUM, SCOPE_SYSMON, label="source-b-sysmon")

        # --- frozen identifiers and fields, measured BEFORE closing A ------
        before_dict = summary_a.to_dict()
        before_fields = {snapshot.name: snapshot.to_dict() for snapshot in summary_a.frozen_fields()}

        assert summary_a.record_num == SHARED_RECORD_NUM
        assert summary_a.location.record_num == 1
        assert summary_a.location.offset == 0x1200  # record starts at chunk+0x200
        assert summary_a.location.chunk_offset == 0x1000
        assert summary_a.location.chunk_index == 0
        assert summary_a.source is not None
        assert summary_a.source.path == str(path_p)
        assert summary_a.source.real_path == os.path.realpath(str(path_p))
        assert summary_a.source.sha256 == hash_a

        assert summary_a.value("EventID") == "4608"
        assert summary_a.value("Channel") == "Security"
        assert summary_a.value("Computer") == "37L4247F27-25"
        assert summary_a.value("Provider@Name") == "Microsoft-Windows-Security-Auditing"
        assert summary_a.value("TimeCreated@SystemTime") == "2016-07-08 18:12:51.681641+00:00"
        assert summary_a.field("Data:UtcTime").state == FieldState.MISSING
        assert "no <Data Name='UtcTime'>" in (summary_a.field("Data:UtcTime").note or "")
        assert summary_a.field("TargetUserName").state == FieldState.MISSING
        assert summary_a.field("TargetUserName").selector == "Data:TargetUserName"

        # The second log shares record number 1 but carries different values.
        assert summary_b.record_num == 1
        assert summary_b.location.offset == 0x1200
        assert summary_b.source.sha256 == hash_b
        assert summary_b.value("EventID") == "16"
        assert summary_b.value("Channel") == "Microsoft-Windows-Sysmon/Operational"
        assert summary_b.value("Computer") == "DESKTOP-DF4ULDE"
        assert summary_b.value("Data:UtcTime") == "2017-09-03 12:53:24.655"

        # Out-of-scope access already has an explicit status on the summary.
        assert summary_a.field("Level").state == FieldState.UNVERIFIED
        assert summary_a.field("Level").value is None
        assert summary_a.field("AnythingNotFrozen").state == FieldState.UNVERIFIED
    finally:
        # Close the first source first; B stays open for the cross-read.
        log_a.__exit__(None, None, None)

    assert log_a._fh is None
    assert log_b._buf is not None  # second context still alive

    # --- compare frozen identifiers/fields BEFORE vs AFTER closing A --------
    after_dict = summary_a.to_dict()
    after_fields = {snapshot.name: snapshot.to_dict() for snapshot in summary_a.frozen_fields()}
    assert after_dict == before_dict
    assert after_fields == before_fields

    # The offline report still renders the previously selected summary.
    report_a = str(summary_a)
    assert "Frozen event summary: source-a-security" in report_a
    assert str(path_p) in report_a
    assert hash_a in report_a
    assert "number=1" in report_a and "offset=0x1200" in report_a
    assert "[read]" in report_a and "4608" in report_a and "Security" in report_a
    assert "[missing]" in report_a and "Data:UtcTime" in report_a

    # Frozen values remain accessible after the mmap is closed.
    assert summary_a.value("EventID") == "4608"
    assert summary_a.value("Channel") == "Security"
    assert summary_a.read_values()["Computer"] == "37L4247F27-25"

    # Unfrozen access returns an explicit UNVERIFIED state, never an mmap
    # error and never a silently guessed value.
    for name in ("Level", "Keywords", "UnknownField"):
        snapshot = summary_a.field(name)
        assert snapshot.state == FieldState.UNVERIFIED
        assert snapshot.value is None
        assert "reopen the original" in (snapshot.note or "")
    assert summary_a.status("Level") is FieldState.UNVERIFIED
    assert summary_a.value("Level", default="fallback") == "fallback"

    # The summary is detached: no Record/mmap reachable from its object graph.
    assert list(_iter_live_references(summary_a)) == []
    summary_a.to_json()  # remains JSON-serializable

    # --- reopen the genuine (still unchanged) source A to verify fields -----
    verified = summary_a.verify(["Level", "Keywords"])
    assert [(snapshot.name, snapshot.state, snapshot.value) for snapshot in verified] == [
        ("Level", FieldState.READ, "0"),
        ("Keywords", FieldState.READ, "0x8020000000000000"),
    ]
    # Verification reads do not mutate the frozen scope.
    assert summary_a.field("Level").state == FieldState.UNVERIFIED

    # --- filename reuse: source B's bytes now occupy path P -----------------
    shutil.copyfile(path_q, path_p)
    current_at_p = SourceIdentity.identify(str(path_p))
    assert current_at_p.sha256 == hash_b
    assert current_at_p.fingerprint != summary_a.fingerprint
    assert current_at_p.fingerprint == summary_b.fingerprint  # byte-identical copy

    # Open "another source" from the very same path.
    log_c = evtx.Evtx(str(path_p))
    log_c.__enter__()
    try:
        summary_c = book.freeze(log_c, SHARED_RECORD_NUM, SCOPE_SECURITY, label="source-c-reused-path")
    finally:
        log_c.__exit__(None, None, None)
    log_b.__exit__(None, None, None)

    # Same record number and even same offset, but a different actual source.
    assert summary_c.record_num == summary_a.record_num == 1
    assert summary_c.location.offset == summary_a.location.offset == 0x1200
    assert summary_c.source is not None and summary_c.source.path == summary_a.source.path == str(path_p)
    assert summary_c.fingerprint == current_at_p.fingerprint
    assert summary_c.fingerprint != summary_a.fingerprint

    # The new log's fields differ from the old summary despite shared numbers.
    assert summary_c.value("EventID") == "16"
    assert summary_c.value("Channel") == "Microsoft-Windows-Sysmon/Operational"
    assert summary_c.value("Computer") == "DESKTOP-DF4ULDE"
    assert summary_c.value("Provider@Name") == "Microsoft-Windows-Sysmon"
    assert summary_c.field("Data:UtcTime").state == FieldState.READ
    assert summary_c.field("TargetUserName").state == FieldState.MISSING  # Sysmon rec1 has no such Data

    # --- provenance-safe bookkeeping: path reuse must not re-attribute ------
    assert book.get(path=str(path_p), record_num=1, source=summary_a.source) is summary_a
    assert book.get(path=str(path_p), record_num=1, source=current_at_p) is summary_c
    assert book.get(record_num=1, source=summary_a.source) is summary_a
    assert book.for_source(summary_a.source) == [summary_a]
    assert {item.label for item in book.for_path(str(path_p))} == {
        "source-a-security",
        "source-c-reused-path",
    }

    current_identity, historical, changed = book.check_path_reuse(str(path_p))
    assert current_identity.fingerprint == current_at_p.fingerprint
    assert changed is True
    assert {item.label for item in historical} == {"source-a-security", "source-c-reused-path"}

    assert summary_a.is_same_source(current_at_p) is False
    assert summary_c.is_same_source(current_at_p) is True
    assert summary_a.is_same_source(summary_a.source) is True

    # The old report still describes the OLD actual file, not the new log.
    report_a_after_reuse = str(summary_a)
    assert hash_a in report_a_after_reuse
    assert "4608" in report_a_after_reuse
    assert "37L4247F27-25" in report_a_after_reuse
    assert "DESKTOP-DF4ULDE" not in report_a_after_reuse
    assert "Microsoft-Windows-Sysmon" not in report_a_after_reuse

    report_c = str(summary_c)
    assert hash_b in report_c
    assert "16" in report_c and "DESKTOP-DF4ULDE" in report_c

    # Reopening the OLD summary through the reused path is refused by identity
    # check rather than silently verifying against the new log.
    with pytest.raises(SourceIdentityMismatchError):
        summary_a.verify(["Level"])
    with pytest.raises(SourceIdentityMismatchError):
        with frozen.reopen_original(summary_a):
            pass

    # The new summary can still be reopened against the file currently at P.
    verified_c = summary_c.verify(["Level"])
    assert verified_c[0].state == FieldState.READ


def test_book_rejects_non_summary():
    book = SourceBook()
    with pytest.raises(TypeError):
        book.add(object())


def test_evtx_context_methods_integration(data_path):
    """The Evtx context exposes on-demand preview and explicit freeze."""
    path = os.path.join(data_path, SECURITY_FIXTURE)
    log = evtx.Evtx(path)

    # Context-guarded access fails clearly before __enter__.
    with pytest.raises(TypeError):
        log.freeze_summary(SHARED_RECORD_NUM, ["EventID"])
    with pytest.raises(TypeError):
        log.preview_record(SHARED_RECORD_NUM)

    with log:
        preview = log.preview_record(SHARED_RECORD_NUM)
        assert preview.read("EventID").value == "4608"

        summary = log.freeze_summary(
            SHARED_RECORD_NUM,
            ["EventID", "Channel", "Data:UtcTime"],
            label="via-evtx-method",
        )
        assert isinstance(summary, FrozenEventSummary)
        assert summary.label == "via-evtx-method"
        assert summary.value("EventID") == "4608"
        assert summary.field("Data:UtcTime").state == FieldState.MISSING

    # The summary is usable after the Evtx context closed its mmap.
    assert log._fh is None
    assert log._buf.closed
    assert summary.value("Channel") == "Security"
    assert summary.field("Level").state == FieldState.UNVERIFIED
    assert "4608" in str(summary)
