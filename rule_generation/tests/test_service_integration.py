"""Real Uvicorn + WebSocket integration tests for the Falcon service."""

import asyncio
import unittest
import urllib.error

from rule_generation.acceptance import http_get_json
from rule_generation.acceptance import http_get_text
from rule_generation.acceptance import http_post_json
from rule_generation.acceptance import sequence_report
from rule_generation.acceptance import tick_report
from rule_generation.acceptance import wait_until
from rule_generation.acceptance import WsClient
from rule_generation.server import start_server
from rule_generation.service import RuleSwitchService
from rule_generation.trace import validate_trace


class ServiceIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.service = RuleSwitchService(tick_interval=0.01, echo_trace=False)
        self.app = self.service.create_app()
        self._server_cm = start_server(self.app, log_level='error')
        self.base_url, self.port, _server = await self._server_cm.__aenter__()
        self.ws_base = f'ws://127.0.0.1:{self.port}'
        self.service.hub.start_feed()

    async def asyncTearDown(self) -> None:
        await self.service.hub.stop_feed()
        await self._server_cm.__aexit__(None, None, None)
        self.service.trace.close()

    async def test_status_and_html_reflect_current_generation(self):
        status = await http_get_json(f'{self.base_url}/status')
        self.assertEqual(status['current_generation'], 1)
        self.assertEqual(status['current_rule'], 'trial-v1')

        page = await http_get_text(f'{self.base_url}/status/page')
        self.assertIn('规则代状态', page)
        self.assertIn('trial-v1', page)

    async def test_unknown_control_action_is_rejected(self):
        with self.assertRaises(urllib.error.HTTPError) as caught:
            await http_post_json(f'{self.base_url}/admin/rules', {'action': 'nope'})
        self.assertEqual(caught.exception.code, 400)

    async def test_switch_pins_old_console_and_new_uses_standard(self):
        old_console = await WsClient(f'{self.ws_base}/ws/console').connect()
        producer = await WsClient(f'{self.ws_base}/ws/producer').connect()
        await wait_until(
            lambda: len(old_console.frames) >= 5 and len(producer.frames) >= 5,
            timeout=10,
        )

        self.assertEqual(old_console.headers.get('x-rule-generation'), '1')
        self.assertEqual(old_console.headers.get('x-wire-protocol'), 'trial-v1')
        old_session = old_console.frames[0]['session']

        response = await http_post_json(
            f'{self.base_url}/admin/rules', {'action': 'withdraw_trial'}
        )
        self.assertTrue(response['switch']['changed'])
        self.assertIn(old_session, response['retired_console_sessions'])

        await wait_until(old_console.is_closed, timeout=8)
        self.assertEqual(old_console.close_code, 1000)
        old_seq = sequence_report(old_console.frames, key='n')
        self.assertTrue(old_seq['contiguous'], old_seq['sequences'])
        self.assertTrue(
            all(f.get('protocol') == 'trial-v1' for f in old_console.frames)
        )
        self.assertEqual(old_console.frames[-1]['type'], 'trial.retired')

        new_console = await WsClient(f'{self.ws_base}/ws/console').connect()
        await wait_until(lambda: len(new_console.frames) >= 5, timeout=8)
        self.assertEqual(new_console.headers.get('x-rule-generation'), '2')
        self.assertEqual(new_console.headers.get('x-wire-protocol'), 'standard-v2')
        new_seq = sequence_report(new_console.frames, key='seq')
        self.assertTrue(new_seq['contiguous'])
        self.assertTrue(
            all(f.get('protocol') == 'standard-v2' for f in new_console.frames)
        )

        producer_seq = sequence_report(producer.frames, key='seq')
        producer_ticks = tick_report(producer.frames)
        self.assertTrue(producer_seq['contiguous'], producer_seq['sequences'])
        self.assertTrue(producer_ticks['consecutive'], producer_ticks['gaps'])

        await new_console.close()
        await producer.close()
        await old_console.close()
        await self.service.hub.wait_sessions_empty(timeout=5)

        validation = validate_trace(self.service.trace.events)
        self.assertTrue(validation.ok, validation.errors)
        self.assertEqual(validation.exit_count, 3)

        status = await http_get_json(f'{self.base_url}/status')
        self.assertEqual(status['current_generation'], 2)
        self.assertEqual(status['session_count'], 0)

    async def test_producer_stream_survives_repeated_switch_calls(self):
        producer = await WsClient(f'{self.ws_base}/ws/producer').connect()
        await wait_until(lambda: len(producer.frames) >= 6, timeout=10)
        await http_post_json(
            f'{self.base_url}/admin/rules', {'action': 'withdraw_trial'}
        )
        await asyncio.sleep(0.2)
        await http_post_json(
            f'{self.base_url}/admin/rules', {'action': 'withdraw_trial'}
        )
        await asyncio.sleep(0.3)
        seq = sequence_report(producer.frames, key='seq')
        ticks = tick_report(producer.frames)
        self.assertTrue(seq['contiguous'])
        self.assertTrue(ticks['consecutive'])
        self.assertIsNone(producer.close_exc)
        await producer.close()


if __name__ == '__main__':
    unittest.main()
