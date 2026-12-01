# Copyright 2026 The NATS Authors
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""
Tests for delivery-instance-bound JetStream ACK results.

The end-to-end acceptance scenario (real nats-py client + scripted fake NATS
server, push callback + pull + delayed receipt + redelivery) lives in
``nats/examples/js_ack_result.py`` and is executed here as well.  The unit
tests below exercise the tracker and ``Msg.ack_result`` state machine with a
minimal fake client.

Runs with the repository virtualenv without pytest or a nats-server binary::

    .venv/bin/python nats/tests/test_js_ack_result.py

Under pytest the ``unittest.TestCase`` classes are collected normally.
"""

from __future__ import annotations

import importlib.util
import os
import sys
import unittest
from pathlib import Path
from typing import Any, List, Optional

from nats.aio.msg import Msg
from nats.errors import TimeoutError as NatsTimeoutError
from nats.js import AckState, AckTracker, DeliveryId

_EXAMPLE_PATH = Path(__file__).resolve().parents[1] / "examples" / "js_ack_result.py"
_spec = importlib.util.spec_from_file_location("js_ack_result_acceptance", _EXAMPLE_PATH)
assert _spec is not None and _spec.loader is not None
acceptance = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = acceptance
_spec.loader.exec_module(acceptance)


PUSH_ACK_1 = "$JS.ACK.ORDERS.push-demo.1.1.1.1733000000000000000.0"
PUSH_ACK_2 = "$JS.ACK.ORDERS.push-demo.2.1.2.1733000001000000000.0"
PULL_ACK_C1 = "$JS.ACK.ORDERS.pull-demo.1.3.2.1733000002000000000.0"
PULL_ACK_C2 = "$JS.ACK.ORDERS.pull-demo.2.3.3.1733000003000000000.0"


class FakeClient:
    """Minimal NATS client recording publish/request calls."""

    def __init__(
        self,
        request_msg: Optional[Msg] = None,
        request_error: Optional[BaseException] = None,
    ) -> None:
        self.published: List[tuple] = []
        self.requests: List[tuple] = []
        self._request_msg = request_msg
        self._request_error = request_error

    async def publish(self, subject: str, payload: bytes = b"", reply: str = "", headers: Any = None) -> None:
        self.published.append((subject, payload, reply))

    async def request(self, subject: str, payload: bytes = b"", timeout: float = 1.0, headers: Any = None) -> Msg:
        self.requests.append((subject, payload, timeout))
        if self._request_error is not None:
            raise self._request_error
        if self._request_msg is not None:
            return self._request_msg
        return Msg(self, subject=subject, data=b"")


def make_msg(reply: str, client: Optional[FakeClient] = None, data: bytes = b"payload") -> Msg:
    return Msg(client if client is not None else FakeClient(), subject="_INBOX.deliver", reply=reply, data=data)


class AckTrackerTests(unittest.IsolatedAsyncioTestCase):
    def test_redelivery_expires_previous_attempt_handle(self) -> None:
        tracker = AckTracker()
        first = make_msg(PUSH_ACK_1)
        second = make_msg(PUSH_ACK_2)

        handle_first = tracker.register(first)
        handle_second = tracker.register(second)

        self.assertEqual(handle_first.delivery.num_delivered, 1)
        self.assertEqual(handle_second.delivery.num_delivered, 2)
        self.assertEqual(handle_first.delivery.stream_seq, 1)
        self.assertEqual(handle_second.delivery.stream_seq, 1)
        self.assertTrue(handle_first.expired)
        self.assertIs(handle_first.superseded_by, handle_second.delivery)
        self.assertFalse(handle_second.expired)
        self.assertIs(tracker.current_for(handle_second.delivery), handle_second)
        self.assertTrue(tracker.is_current(handle_second))
        self.assertFalse(tracker.is_current(handle_first))
        self.assertEqual(handle_first.state, AckState.EXPIRED)
        self.assertEqual(handle_second.state, AckState.PENDING)
        # The real message objects carry their bound handles.
        self.assertIs(first._ack_handle, handle_first)
        self.assertIs(second._ack_handle, handle_second)

    def test_different_messages_are_independent(self) -> None:
        tracker = AckTracker()
        push_one = tracker.register(make_msg(PUSH_ACK_1))
        pull_c1 = tracker.register(make_msg(PULL_ACK_C1))
        pull_c2 = tracker.register(make_msg(PULL_ACK_C2))

        self.assertFalse(push_one.expired)
        self.assertTrue(pull_c1.expired)
        self.assertIs(pull_c1.superseded_by, pull_c2.delivery)
        self.assertEqual(len(tracker.handles), 3)
        self.assertEqual({h.delivery.reply for h in tracker.expired_handles()}, {PULL_ACK_C1})

    def test_status_or_heartbeat_frames_are_not_tracked(self) -> None:
        tracker = AckTracker()
        status_like = Msg(FakeClient(), subject="_INBOX.deliver", reply="", data=b"")
        self.assertIsNone(tracker.register(status_like))
        self.assertEqual(tracker.handles, ())
        self.assertIsNone(status_like._ack_handle)

    def test_delivery_id_parses_v2_subject(self) -> None:
        v2 = "$JS.ACK._.acc-hash.ORDERS.push-demo.3.7.9.1733000000000000000.42.random-token"
        msg = make_msg(v2)
        delivery = DeliveryId.from_message(msg)
        self.assertEqual(delivery.stream, "ORDERS")
        self.assertEqual(delivery.consumer, "push-demo")
        self.assertEqual(delivery.num_delivered, 3)
        self.assertEqual(delivery.stream_seq, 7)
        self.assertEqual(delivery.consumer_seq, 9)
        self.assertEqual(msg.metadata.num_pending, 42)
        self.assertEqual(delivery.domain, "")


class AckResultMessageTests(unittest.IsolatedAsyncioTestCase):
    async def test_plain_ack_interface_is_unchanged(self) -> None:
        client = FakeClient()
        msg = make_msg(PUSH_ACK_1, client=client)

        result = await msg.ack()

        self.assertIsNone(result)
        self.assertTrue(msg.is_acked)
        self.assertEqual(client.published, [(PUSH_ACK_1, b"", "")])

    async def test_one_way_ack_result_reports_sent_to_own_destination(self) -> None:
        client = FakeClient()
        msg = make_msg(PUSH_ACK_1, client=client)

        result = await msg.ack_result()

        self.assertEqual(result.state, AckState.SENT)
        self.assertEqual(result.mode, "oneway")
        self.assertEqual(result.ack_subject, PUSH_ACK_1)
        self.assertIsNone(result.server_confirmed)
        self.assertTrue(result.ack_sent)
        self.assertFalse(result.expired)
        self.assertEqual(client.published, [(PUSH_ACK_1, b"", "")])
        self.assertTrue(msg.is_acked)

    async def test_wait_ack_result_confirmed(self) -> None:
        client = FakeClient(request_msg=Msg(None, subject="_INBOX.reply", data=b""))
        msg = make_msg(PUSH_ACK_1, client=client)

        result = await msg.ack_result(wait=True, timeout=1.0)

        self.assertEqual(result.state, AckState.CONFIRMED)
        self.assertTrue(result.confirmed)
        self.assertIs(result.server_confirmed, True)
        self.assertEqual(client.requests[0][0], PUSH_ACK_1)

    async def test_wait_ack_result_timeout_is_unknown_not_confirmed(self) -> None:
        client = FakeClient(request_error=NatsTimeoutError("nats: timeout"))
        msg = make_msg(PULL_ACK_C1, client=client)

        result = await msg.ack_result(wait=True, timeout=0.01)

        self.assertEqual(result.state, AckState.UNKNOWN)
        self.assertTrue(result.unknown)
        self.assertIs(result.server_confirmed, False)
        self.assertEqual(result.ack_subject, PULL_ACK_C1)
        # The ACK request (which carries the ACK frame) was still attempted.
        self.assertEqual(client.requests[0][0], PULL_ACK_C1)

    async def test_late_receipt_on_superseded_attempt_is_expired(self) -> None:
        client = FakeClient(request_msg=Msg(None, subject="_INBOX.reply", data=b""))
        tracker = AckTracker()
        old = make_msg(PUSH_ACK_1, client=client)
        new = make_msg(PUSH_ACK_2, client=client)
        tracker.register(old)
        tracker.register(new)

        result = await old.ack_result(wait=True, timeout=1.0)

        self.assertEqual(result.state, AckState.EXPIRED)
        self.assertTrue(result.expired)
        self.assertIs(result.server_confirmed, True)
        self.assertTrue(result.confirmed)
        self.assertEqual(result.delivery.reply, PUSH_ACK_1)
        self.assertEqual(result.superseded_by.reply, PUSH_ACK_2)
        # The new attempt object is untouched and still pending.
        self.assertFalse(new.is_acked)
        self.assertEqual(new._ack_handle.state, AckState.PENDING)


class AcceptanceScenarioTests(unittest.IsolatedAsyncioTestCase):
    async def test_interleaved_push_pull_delayed_ack_redelivery(self) -> None:
        transport = os.environ.get("JS_ACK_ACCEPTANCE_TRANSPORT", "auto")
        report = await acceptance.run_acceptance(transport=transport)
        if not report["passed"]:
            failed = [check for check in report["checks"] if not check["passed"]]
            self.fail(
                "acceptance scenario failed: " + "; ".join(f"{check['name']} ({check['detail']})" for check in failed)
            )
        self.assertEqual(report["failure_count"], 0)
        self.assertGreaterEqual(report["check_count"], 40)
        # Six delivery instances, six ACK frames to six distinct destinations.
        self.assertEqual(len(report["ack_destinations"]), 6)
        self.assertEqual(len(set(report["ack_destinations"])), 6)


if __name__ == "__main__":
    unittest.main(verbosity=2)
