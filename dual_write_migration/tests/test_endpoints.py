"""Tests for the two endpoint contracts: precision tiers and strict bytea."""

from datetime import datetime, timezone

import pytest

from dualwrite.endpoints import (
    EndpointConfig,
    EndpointError,
    MemoryBackend,
    LegacyEndpoint,
    StagingEndpoint,
    _truncate,
)
from dualwrite.model import Segment, SegmentRecord, Target, new_segment_id


def _record(payload: bytes = b"Zbody\xa5", us: int = 123456) -> SegmentRecord:
    return SegmentRecord(
        business_seq=1,
        captured_at=datetime(2026, 1, 1, tzinfo=timezone.utc).replace(
            microsecond=us
        ),
        payload=payload,
        sensor="s1",
    )


def _segment(record: SegmentRecord) -> Segment:
    return Segment(
        segment_id=new_segment_id(), start_seq=1, records=(record,)
    )


def test_truncate_precision_tiers():
    ts = datetime(2026, 1, 1, tzinfo=timezone.utc).replace(microsecond=123456)
    assert _truncate(ts, 3).microsecond == 123000
    assert _truncate(ts, 6).microsecond == 123456


def test_legacy_accepts_unframed_payload_and_keeps_milliseconds():
    backend = MemoryBackend(Target.LEGACY, strict=False, micros=3)
    ep = LegacyEndpoint(EndpointConfig("legacy", "acq_legacy"), backend)
    outcome = ep.copy_segment(_segment(_record(payload=b"raw-bytes", us=123456)))
    assert outcome.ok
    stored = backend.stored()[0]
    assert stored[2] == b"raw-bytes"
    assert stored[1].microsecond == 123000


def test_staging_rejects_unframed_payload():
    backend = MemoryBackend(Target.STAGING, strict=True, micros=6)
    ep = StagingEndpoint(EndpointConfig("staging", "acq_staging"), backend)
    outcome = ep.copy_segment(_segment(_record(payload=b"raw-bytes")))
    assert not outcome.ok
    assert "envelope" in outcome.error
    assert backend.stored() == []


def test_staging_keeps_microsecond_precision():
    backend = MemoryBackend(Target.STAGING, strict=True, micros=6)
    ep = StagingEndpoint(EndpointConfig("staging", "acq_staging"), backend)
    outcome = ep.copy_segment(_segment(_record(us=123456)))
    assert outcome.ok
    assert backend.stored()[0][1].microsecond == 123456


def test_staging_backend_fault_injection_by_sequence():
    backend = MemoryBackend(Target.STAGING, strict=True, micros=6)
    backend.configure_fault({7}, "transient abort")
    ep = StagingEndpoint(EndpointConfig("staging", "acq_staging"), backend)
    record = SegmentRecord(
        business_seq=7,
        captured_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        payload=b"Zbody\xa5",
        sensor="s1",
    )
    bad = Segment(
        segment_id=new_segment_id(),
        start_seq=7,
        records=(record,),
    )
    with pytest.raises(EndpointError):
        backend.copy_in(
            "t", ep.full_columns(), True,
            ep._prepare_rows(bad), ep.full_type_names(),
        )
