"""Run both timelines through the corrected and legacy gateways.

Usage from the repository root:

    PYTHONPATH=examples .venv/bin/python -m h2_incident_attribution.replay_demo
"""
from __future__ import annotations

from .attribution import AttributionEngine, Outcome, StreamEndedOrigin, TerminalKind
from .naive_gateway import NaiveGateway, NaiveGatewayReport
from .timelines import ReceiveSplit, RecordedTimeline, build_goaway_timeline, build_reset_timeline

SPLITS = (ReceiveSplit.FRAME_BY_FRAME, ReceiveSplit.COALESCED)


def run_corrected(timeline: RecordedTimeline, split: ReceiveSplit) -> AttributionEngine:
    engine = AttributionEngine()
    engine.ingest(timeline.replay(split))
    return engine


def run_naive(timeline: RecordedTimeline, split: ReceiveSplit) -> NaiveGatewayReport:
    gateway = NaiveGateway()
    return gateway.ingest(timeline.replay(split))


def describe(timeline: RecordedTimeline) -> None:
    print(f"\n=== {timeline.name} ===")
    print(timeline.description)
    for split in SPLITS:
        engine = run_corrected(timeline, split)
        snapshot = engine.snapshot()
        report = run_naive(timeline, split)
        print(f"\n[{split.value}]")
        connection_open = snapshot.connection.terminated is False
        for stream_id in timeline.stream_ids:
            evidence = snapshot.stream(stream_id)
            print(
                f"  stream {stream_id}: "
                f"provisional={evidence.provisional_statuses} "
                f"final={evidence.final_status} "
                f"chunks={evidence.data_chunks} "
                f"bytes={evidence.data_bytes} "
                f"trailers={evidence.trailers} "
                f"terminal={evidence.terminal.value} "
                f"end_origin={evidence.stream_ended_origin.value} "
                f"reset={evidence.reset_error_code} "
                f"-> {evidence.conclusion(connection_open).value}"
            )
        print(
            "  connection: "
            f"terminated={snapshot.connection.terminated} "
            f"goaway_error={snapshot.connection.goaway_error_code} "
            f"last_stream_id={snapshot.connection.goaway_last_stream_id}"
        )
        print(
            "  corrected counters: "
            f"outcomes={ {k: v.value for k, v in snapshot.outcomes().items()} } "
            f"unresolved={snapshot.unresolved_stream_ids()} "
            f"duplicate_terminations_ignored={engine.duplicate_terminations_ignored}"
        )
        print(
            "  legacy gateway counters: "
            f"final_responses={report.final_responses} "
            f"graceful_completions={report.graceful_completions} "
            f"peer_resets={report.peer_resets} "
            f"closed_by_connection={report.streams_closed_by_connection} "
            f"verdicts={report.stream_verdicts}"
        )


def main() -> None:
    for builder in (build_reset_timeline, build_goaway_timeline):
        describe(builder())

    # Sanity assertions for the two headline incident rules.
    reset_timeline = build_reset_timeline()
    goaway_timeline = build_goaway_timeline()
    for split in SPLITS:
        reset_snapshot = run_corrected(reset_timeline, split).snapshot()
        goaway_snapshot = run_corrected(goaway_timeline, split).snapshot()
        assert reset_snapshot.stream(1).conclusion() is Outcome.COMPLETED
        assert reset_snapshot.stream(3).conclusion() is Outcome.RESET_BY_PEER
        assert goaway_snapshot.stream(1).conclusion() is Outcome.COMPLETED
        assert goaway_snapshot.stream(3).conclusion(False) is Outcome.UNKNOWN
        assert goaway_snapshot.unresolved_stream_ids() == [3]
        assert goaway_snapshot.stream(3).provisional_statuses == [103]

    coalesced_reset = run_corrected(reset_timeline, ReceiveSplit.COALESCED).snapshot()
    assert coalesced_reset.stream(1).terminal is TerminalKind.GRACEFUL_END
    assert coalesced_reset.stream(1).stream_ended_origin is StreamEndedOrigin.ATTACHED
    print("\nAll attribution assertions passed.")


if __name__ == "__main__":
    main()
