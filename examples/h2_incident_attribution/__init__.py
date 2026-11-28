"""Replayable h2 receiver timelines and evidence-based incident attribution."""
from __future__ import annotations

from .attribution import (
    AttributionEngine,
    AttributionSnapshot,
    ConnectionEvidence,
    Outcome,
    StreamEndedOrigin,
    StreamEvidence,
    TerminalKind,
)
from .naive_gateway import NaiveGateway, NaiveGatewayReport
from .timelines import (
    ReceiveSplit,
    RecordedTimeline,
    build_goaway_timeline,
    build_reset_timeline,
)

__all__ = [
    "AttributionEngine",
    "AttributionSnapshot",
    "ConnectionEvidence",
    "NaiveGateway",
    "NaiveGatewayReport",
    "Outcome",
    "ReceiveSplit",
    "RecordedTimeline",
    "StreamEndedOrigin",
    "StreamEvidence",
    "TerminalKind",
    "build_goaway_timeline",
    "build_reset_timeline",
]
