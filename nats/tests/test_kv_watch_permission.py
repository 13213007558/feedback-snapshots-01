"""Focused tests for prefix-scoped KeyValue watches using a fake JetStream."""

from __future__ import annotations

import datetime
import unittest
from types import SimpleNamespace
from typing import Optional

import nats.errors
from nats.aio.msg import Msg
from nats.js.errors import KeyWatchPermissionError, KeyWatchPermissionRevokedError
from nats.js.kv import KeyWatchPermission, KeyValue


class FakeSubscription:
    """Minimal push subscription used by the real KeyValue.watch code path."""

    def __init__(self, subject: str, callback, pending: int = 0) -> None:
        self.subject = subject
        self._callback = callback
        self._delivered = 0
        self._pending = pending
        self.closed = False
        self.unsubscribed = 0

    @property
    def delivered(self) -> int:
        return self._delivered

    async def consumer_info(self):
        return SimpleNamespace(
            num_pending=self._pending,
            config=SimpleNamespace(filter_subject=self.subject),
        )

    async def unsubscribe(self) -> None:
        self.closed = True
        self.unsubscribed += 1

    async def deliver(
        self,
        key: str,
        value: bytes,
        *,
        pending: int,
        stream_seq: int,
        op: Optional[str] = None,
    ) -> bool:
        if self.closed:
            return False

        self._delivered += 1
        metadata = Msg.Metadata(
            sequence=Msg.Metadata.SequencePair(stream=stream_seq, consumer=self._delivered),
            num_pending=pending,
            num_delivered=1,
            timestamp=datetime.datetime.now(datetime.timezone.utc),
            stream="KV_TEST",
            consumer="fake",
        )
        headers = {"KV-Operation": op} if op else None
        msg = Msg(
            None,
            subject=f"$KV.TEST.{key}",
            data=value,
            headers=headers,
            _metadata=metadata,
        )
        await self._callback(msg)
        return True


class FakeJetStream:
    """Records real subscriptions and lets a test deliver ordered messages."""

    def __init__(self) -> None:
        from nats.js import api

        self._timeout = 5.0
        self._prefix = api.DEFAULT_PREFIX
        self.subscriptions: list[FakeSubscription] = []
        self.pending_by_subject: dict[str, int] = {}

    async def subscribe(self, subject: str, **kwargs) -> FakeSubscription:
        sub = FakeSubscription(subject, kwargs["cb"], pending=self.pending_by_subject.get(subject, 0))
        self.subscriptions.append(sub)
        return sub


async def drain_initial(watcher) -> list[KeyValue.Entry]:
    entries = []
    while True:
        item = await watcher.updates(timeout=2.0)
        if item is None:
            return entries
        entries.append(item)


class KeyWatchPermissionTest(unittest.IsolatedAsyncioTestCase):
    def make_kv(self) -> tuple[KeyValue, FakeJetStream]:
        js = FakeJetStream()
        kv = KeyValue(name="TEST", stream="KV_TEST", pre="$KV.TEST.", js=js, direct=False)
        return kv, js

    async def test_stopping_one_watcher_keeps_the_sibling_and_other_observer(self) -> None:
        kv, js = self.make_kv()
        permission = KeyWatchPermission("config.team")

        first = await kv.watch(">", permission=permission)
        second = await kv.watch("config.team.*", permission=permission)
        unrelated = await kv.watch(">")

        first_sub, second_sub, unrelated_sub = js.subscriptions

        await first.updates(timeout=1.0)
        await second.updates(timeout=1.0)
        await unrelated.updates(timeout=1.0)

        await first.stop()

        self.assertTrue(first_sub.closed)
        self.assertFalse(second_sub.closed)
        self.assertFalse(unrelated_sub.closed)

        await second_sub.deliver("config.team.a", b"a-1", pending=0, stream_seq=1)
        await unrelated_sub.deliver("config.team.a", b"a-1", pending=0, stream_seq=1)
        self.assertEqual((await second.updates(timeout=1.0)).value, b"a-1")
        self.assertEqual((await unrelated.updates(timeout=1.0)).value, b"a-1")

        await second.stop()
        await unrelated.stop()
        await permission.revoke()

    async def test_permission_narrows_the_real_subscription(self) -> None:
        kv, js = self.make_kv()
        permission = KeyWatchPermission("config.team")

        restricted = await kv.watch(">", permission=permission)
        self.assertEqual(js.subscriptions[-1].subject, "$KV.TEST.config.team.>")

        targeted = await kv.watch("config.team.*", permission=permission)
        self.assertEqual(js.subscriptions[-1].subject, "$KV.TEST.config.team.*")

        unrestricted = await kv.watch(">")
        self.assertEqual(js.subscriptions[-1].subject, "$KV.TEST.>")

        await restricted.stop()
        await targeted.stop()
        await unrestricted.stop()

    async def test_permission_rejects_wider_patterns(self) -> None:
        kv, _ = self.make_kv()
        permission = KeyWatchPermission("config.team")

        with self.assertRaises(KeyWatchPermissionError):
            await kv.watch("config.other.*", permission=permission)

        with self.assertRaises(KeyWatchPermissionError):
            await kv.watch("*", permission=permission)

        with self.assertRaises(KeyWatchPermissionError):
            await kv.watch("config", permission=permission)

        await permission.revoke()

        with self.assertRaises(KeyWatchPermissionRevokedError):
            await kv.watch(">", permission=permission)

    async def test_initial_snapshot_and_live_updates_respect_permission(self) -> None:
        kv, js = self.make_kv()
        permission = KeyWatchPermission("config.team", description="team administrators")

        # The fake server considers two approved keys pending for the scoped
        # consumer and three keys pending for the observer watching everything.
        js.pending_by_subject["$KV.TEST.config.team.>"] = 2
        js.pending_by_subject["$KV.TEST.>"] = 3

        restricted = await kv.watch(">", permission=permission)
        unrestricted = await kv.watch(">")
        restricted_sub = js.subscriptions[0]
        unrestricted_sub = js.subscriptions[1]

        # Even if a permissive fake delivers an out-of-scope value to the scoped
        # subscription, the callback boundary must drop it.
        await restricted_sub.deliver("config.other.x", b"other-1", pending=2, stream_seq=4)
        await restricted_sub.deliver("config.team.a", b"a-1", pending=1, stream_seq=2)
        await restricted_sub.deliver("config.team.b", b"b-1", pending=0, stream_seq=3)

        await unrestricted_sub.deliver("config.team.a", b"a-1", pending=2, stream_seq=2)
        await unrestricted_sub.deliver("config.other.x", b"other-1", pending=1, stream_seq=4)
        await unrestricted_sub.deliver("config.team.b", b"b-1", pending=0, stream_seq=3)

        restricted_initial = await drain_initial(restricted)
        unrestricted_initial = await drain_initial(unrestricted)

        self.assertEqual([entry.key for entry in restricted_initial], ["config.team.a", "config.team.b"])
        self.assertEqual(
            [entry.key for entry in unrestricted_initial], ["config.team.a", "config.other.x", "config.team.b"]
        )

        # Live updates: the scoped watch sees team.a change, not the sibling
        # namespace; the unrestricted observer keeps seeing both.
        await restricted_sub.deliver("config.team.a", b"a-2", pending=0, stream_seq=5)
        await restricted_sub.deliver("config.other.x", b"other-2", pending=0, stream_seq=6)

        await unrestricted_sub.deliver("config.team.a", b"a-2", pending=0, stream_seq=5)
        await unrestricted_sub.deliver("config.other.x", b"other-2", pending=0, stream_seq=6)

        entry = await restricted.updates(timeout=1.0)
        self.assertEqual(entry.key, "config.team.a")
        self.assertEqual(entry.value, b"a-2")

        with self.assertRaises(nats.errors.TimeoutError):
            await restricted.updates(timeout=0.1)

        first = await unrestricted.updates(timeout=1.0)
        second = await unrestricted.updates(timeout=1.0)
        self.assertEqual([first.key, second.key], ["config.team.a", "config.other.x"])

        await restricted.stop()
        await unrestricted.stop()

    async def test_revoke_closes_only_watchers_created_with_that_permission(self) -> None:
        kv, js = self.make_kv()
        team_permission = KeyWatchPermission("config.team")
        other_permission = KeyWatchPermission("config.other")

        team_a = await kv.watch(">", permission=team_permission)
        team_b = await kv.watch("config.team.*", permission=team_permission)
        other = await kv.watch(">", permission=other_permission)
        unrestricted = await kv.watch(">")

        team_a_sub, team_b_sub, other_sub, unrestricted_sub = js.subscriptions

        # All four watches start against empty snapshots, so each receives
        # the EOD marker immediately.
        await team_a.updates(timeout=1.0)
        await team_b.updates(timeout=1.0)
        await other.updates(timeout=1.0)
        await unrestricted.updates(timeout=1.0)

        await team_permission.revoke()

        self.assertTrue(team_permission.revoked)
        self.assertFalse(other_permission.revoked)
        self.assertTrue(team_a_sub.closed)
        self.assertTrue(team_b_sub.closed)
        self.assertFalse(other_sub.closed)
        self.assertFalse(unrestricted_sub.closed)
        self.assertEqual(team_a_sub.unsubscribed, 1)
        self.assertEqual(team_b_sub.unsubscribed, 1)

        with self.assertRaises(StopAsyncIteration):
            await team_a.__anext__()
        with self.assertRaises(StopAsyncIteration):
            await team_b.__anext__()

        # The surviving observers still deliver live updates.
        await other_sub.deliver("config.other.y", b"y-1", pending=0, stream_seq=10)
        await unrestricted_sub.deliver("config.team.c", b"c-1", pending=0, stream_seq=11)

        other_entry = await other.updates(timeout=1.0)
        self.assertEqual(other_entry.key, "config.other.y")

        unrestricted_entry = await unrestricted.updates(timeout=1.0)
        self.assertEqual(unrestricted_entry.key, "config.team.c")

        # A closed subscription ignores later fake deliveries as well.
        self.assertFalse(await team_a_sub.deliver("config.team.a", b"late", pending=0, stream_seq=12))

        await other.stop()
        await unrestricted.stop()
        await other_permission.revoke()

    async def test_permission_object_validates_and_matches_prefix(self) -> None:
        permission = KeyWatchPermission("config.team.")
        self.assertEqual(permission.prefix, "config.team")
        self.assertTrue(permission.permits("config.team"))
        self.assertTrue(permission.permits("config.team.a"))
        self.assertFalse(permission.permits("config.teamx"))
        self.assertFalse(permission.permits("config.other"))

        with self.assertRaises(ValueError):
            KeyWatchPermission("")
        with self.assertRaises(ValueError):
            KeyWatchPermission("config.*")

    async def test_string_prefix_shorthand_is_accepted(self) -> None:
        kv, js = self.make_kv()

        watcher = await kv.watch(">", permission="config.team")
        self.assertEqual(js.subscriptions[-1].subject, "$KV.TEST.config.team.>")

        watcher_from_alias = await kv.watch("config.team.*", allowed_prefix="config.team")
        self.assertEqual(js.subscriptions[-1].subject, "$KV.TEST.config.team.*")

        with self.assertRaises(ValueError):
            await kv.watch(">", permission="config.team", allowed_prefix="config.other")

        await watcher.stop()
        await watcher_from_alias.stop()

    async def test_revoked_watcher_drops_queued_values(self) -> None:
        kv, js = self.make_kv()
        permission = KeyWatchPermission("config.team")

        watcher = await kv.watch(">", permission=permission)
        sub = js.subscriptions[-1]
        sub._pending = 0

        await watcher.updates(timeout=1.0)

        # Queue a live value, then revoke before the caller drains it.
        await sub.deliver("config.team.a", b"a-1", pending=0, stream_seq=1)

        await permission.revoke()

        with self.assertRaises(StopAsyncIteration):
            await watcher.__anext__()

    async def test_revoke_without_await_stops_new_deliveries_at_once(self) -> None:
        kv, js = self.make_kv()
        permission = KeyWatchPermission("config.team")

        watcher = await kv.watch(">", permission=permission)
        sub = js.subscriptions[-1]
        sub._pending = 0

        await watcher.updates(timeout=1.0)

        # Do not await the returned close handle. The callback must still see
        # the watcher as closing before the background close task is scheduled.
        permission.revoke()
        await sub.deliver("config.team.a", b"late", pending=0, stream_seq=1)

        with self.assertRaises(StopAsyncIteration):
            await watcher.__anext__()


if __name__ == "__main__":
    unittest.main()
