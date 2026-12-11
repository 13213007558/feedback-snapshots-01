"""Tests for trace attribution validation."""

import unittest

from rule_generation.trace import TraceRecorder
from rule_generation.trace import validate_trace


def build_consistent_trace() -> TraceRecorder:
    trace = TraceRecorder()
    # Old console handshake and pre-switch traffic happen under generation 1.
    trace.handshake(
        session_id='old',
        role='console',
        endpoint='/ws/console',
        generation=1,
        rule_id='trial-v1',
        protocol='trial-v1',
    )
    trace.send(
        session_id='old',
        role='console',
        generation=1,
        seq=1,
        kind='trial.hello',
        size=50,
    )
    trace.send(
        session_id='old',
        role='console',
        generation=1,
        seq=2,
        kind='trial.state',
        size=80,
    )
    # The withdrawal update point is recorded after the old handshake.
    trace.rule_switch(
        old=1, new=2, old_rule='trial-v1', new_rule='standard-v2', changed=True
    )
    # The old session finishes under its original trial rule after the switch.
    trace.send(
        session_id='old',
        role='console',
        generation=1,
        seq=3,
        kind='trial.retired',
        size=90,
    )
    trace.exit(
        session_id='old',
        role='console',
        generation=1,
        code=1000,
        reason='trial_rule_withdrawn',
        sent=3,
        received=0,
    )
    # New handshakes after the switch pin generation 2.
    trace.handshake(
        session_id='new',
        role='console',
        endpoint='/ws/console',
        generation=2,
        rule_id='standard-v2',
        protocol='standard-v2',
    )
    trace.send(
        session_id='new', role='console', generation=2, seq=1, kind='hello', size=40
    )
    trace.exit(
        session_id='new',
        role='console',
        generation=2,
        code=1000,
        reason='client_done',
        sent=1,
        received=0,
    )
    return trace


class TraceValidationTests(unittest.TestCase):
    def test_consistent_trace_passes(self):
        report = validate_trace(build_consistent_trace().events)
        self.assertTrue(report.ok, report.errors)
        self.assertEqual(report.handshake_count, 2)
        self.assertEqual(report.exit_count, 2)

    def test_sequence_gap_is_rejected(self):
        trace = TraceRecorder()
        trace.handshake(
            session_id='s',
            role='producer',
            endpoint='/ws/producer',
            generation=2,
            rule_id='standard-v2',
            protocol='standard-v2',
        )
        trace.send(
            session_id='s', role='producer', generation=2, seq=1, kind='hello', size=1
        )
        trace.send(
            session_id='s', role='producer', generation=2, seq=3, kind='state', size=1
        )
        trace.exit(
            session_id='s',
            role='producer',
            generation=2,
            code=1000,
            reason='done',
            sent=2,
            received=0,
        )
        report = validate_trace(trace.events)
        self.assertFalse(report.ok)
        self.assertTrue(any('contiguous prefix' in e for e in report.errors))

    def test_attribution_mismatch_is_rejected(self):
        trace = TraceRecorder()
        trace.handshake(
            session_id='s',
            role='console',
            endpoint='/ws/console',
            generation=1,
            rule_id='trial-v1',
            protocol='trial-v1',
        )
        trace.send(
            session_id='s', role='producer', generation=2, seq=1, kind='hello', size=1
        )
        trace.exit(
            session_id='s',
            role='console',
            generation=1,
            code=1000,
            reason='done',
            sent=1,
            received=0,
        )
        report = validate_trace(trace.events)
        self.assertFalse(report.ok)
        self.assertTrue(any('attribution' in e for e in report.errors))

    def test_switch_generation_order_is_checked(self):
        trace = TraceRecorder()
        trace.rule_switch(
            old=1, new=2, old_rule='trial-v1', new_rule='standard-v2', changed=True
        )
        trace.handshake(
            session_id='late',
            role='console',
            endpoint='/ws/console',
            generation=1,
            rule_id='trial-v1',
            protocol='trial-v1',
        )
        trace.exit(
            session_id='late',
            role='console',
            generation=1,
            code=1000,
            reason='done',
            sent=0,
            received=0,
        )
        report = validate_trace(trace.events)
        self.assertFalse(report.ok)
        self.assertTrue(any('after switch' in e for e in report.errors))

    def test_terminal_line_is_grep_friendly(self):
        trace = TraceRecorder()
        event = trace.handshake(
            session_id='abc',
            role='console',
            endpoint='/ws/console',
            generation=1,
            rule_id='trial-v1',
            protocol='trial-v1',
        )
        line = event.to_terminal_line()
        self.assertIn('event=handshake', line)
        self.assertIn('session=abc', line)
        self.assertIn('gen=1', line)


if __name__ == '__main__':
    unittest.main()
