"""Tests for wire conventions and handshake generation pinning."""

import unittest

from rule_generation.generations import RuleRegistry
from rule_generation.generations import STANDARD_RULE
from rule_generation.generations import TRIAL_RULE
from rule_generation.protocol import PROTOCOL_STANDARD
from rule_generation.protocol import PROTOCOL_TRIAL


class RuleGenerationTests(unittest.TestCase):
    def test_trial_console_uses_legacy_shape(self):
        frame = TRIAL_RULE.encode_state(
            role='console',
            session_id='s1',
            seq=2,
            tick=26,
            canonical={'tick': 26, 'ts': 1.0, 'device': 'prod-01', 'value': 42},
        )
        self.assertEqual(frame['v'], 1)
        self.assertEqual(frame['type'], 'trial.state')
        self.assertEqual(frame['protocol'], PROTOCOL_TRIAL)
        self.assertEqual(frame['n'], 2)
        self.assertEqual(frame['score'], 42)
        self.assertEqual(frame['phase'], 'warmup')

    def test_standard_console_and_producer_share_shape(self):
        canonical = {'tick': 1, 'ts': 1.0, 'device': 'prod-02', 'value': 7}
        console = STANDARD_RULE.encode_state(
            role='console', session_id='s', seq=3, tick=1, canonical=canonical
        )
        producer = STANDARD_RULE.encode_state(
            role='producer', session_id='p', seq=3, tick=1, canonical=canonical
        )
        self.assertEqual(console['type'], 'state')
        self.assertEqual(producer['type'], 'state')
        self.assertEqual(console['protocol'], PROTOCOL_STANDARD)
        self.assertEqual(producer['protocol'], PROTOCOL_STANDARD)
        self.assertNotIn('v', console)
        self.assertEqual(console['seq'], 3)
        self.assertEqual(producer['value'], 7)

    def test_trial_retirement_is_old_rule_terminal_frame(self):
        frame = TRIAL_RULE.encode_retirement(
            session_id='s', seq=9, last_tick=40, reason='trial_rule_withdrawn'
        )
        self.assertEqual(frame['type'], 'trial.retired')
        self.assertEqual(frame['n'], 9)
        self.assertEqual(frame['last_tick'], 40)

    def test_standard_rule_has_no_trial_retirement(self):
        with self.assertRaises(RuntimeError):
            STANDARD_RULE.encode_retirement(
                session_id='s', seq=1, last_tick=None, reason='x'
            )

    def test_pinned_generation_object_survives_registry_swap(self):
        registry = RuleRegistry()
        pinned = registry.current
        switch = registry.withdraw_trial()
        self.assertTrue(switch.changed)
        self.assertEqual(switch.old, 1)
        self.assertEqual(switch.new, 2)
        # The old session keeps using the exact immutable generation object.
        self.assertIs(pinned, TRIAL_RULE)
        self.assertEqual(pinned.console_protocol, PROTOCOL_TRIAL)
        self.assertIs(registry.current, STANDARD_RULE)

    def test_withdraw_is_idempotent_and_generations_monotonic(self):
        registry = RuleRegistry()
        registry.withdraw_trial()
        second = registry.withdraw_trial()
        self.assertFalse(second.changed)
        with self.assertRaises(ValueError):
            registry.publish(TRIAL_RULE)

    def test_client_frame_convention_mismatch_is_flagged(self):
        event = TRIAL_RULE.parse_client('{"type":"state","protocol":"standard-v2"}')
        self.assertTrue(event['_convention_mismatch'])
        event_ok = TRIAL_RULE.parse_client(
            '{"type":"trial.ping","protocol":"trial-v1"}'
        )
        self.assertFalse(event_ok['_convention_mismatch'])

    def test_invalid_client_json_raises(self):
        from rule_generation.protocol import ProtocolError

        with self.assertRaises(ProtocolError):
            TRIAL_RULE.parse_client('not-json')


if __name__ == '__main__':
    unittest.main()
