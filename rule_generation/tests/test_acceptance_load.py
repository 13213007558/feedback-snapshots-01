"""The 32-session / 12 MiB acceptance gate executed as a test."""

import unittest

from rule_generation.acceptance import run_acceptance


class AcceptanceLoadTests(unittest.IsolatedAsyncioTestCase):
    async def test_full_acceptance_scenario_with_32_sessions(self):
        report = await run_acceptance(
            tick_interval=0.005,
            min_frames=5,
            switch_settle=0.12,
            load_sessions=32,
            load_duration=0.9,
            load_min_frames=4,
            echo_trace=False,
        )
        failed = [check for check in report['checks'] if not check['ok']]
        self.assertTrue(report['ok'], f'failed checks: {failed}')
        load = report['load']
        self.assertEqual(load['sessions'], 32)
        self.assertTrue(load['backlog_under_limit'])
        self.assertLess(load['peak_backlog_bytes'], 12 * 1024 * 1024)
        self.assertTrue(load['all_sequences_contiguous'])
        self.assertTrue(load['all_ticks_consecutive'])
        self.assertTrue(report['trace_validation']['ok'])
        self.assertEqual(report['trace_validation']['handshake_count'], 37)
        self.assertEqual(report['trace_validation']['exit_count'], 37)


if __name__ == '__main__':
    unittest.main()
