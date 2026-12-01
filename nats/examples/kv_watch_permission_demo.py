"""Demonstrate prefix-scoped KV watches with an in-process fake JetStream.

Run from the repository root::

    python -m nats.examples.kv_watch_permission_demo
"""

from __future__ import annotations

import asyncio
import datetime
from types import SimpleNamespace

from nats.aio.msg import Msg
from nats.js.kv import KeyValue, KeyWatchPermission


class _FakeSubscription:
    def __init__(self, subject: str, callback) -> None:
        self.subject = subject
        self._callback = callback
        self._delivered = 0
        self._pending = 0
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
        self.unsubscribed += 1

    async def deliver(self, key: str, value: bytes, *, pending: int, stream_seq: int, op: str | None = None) -> None:
        self._delivered += 1
        metadata = Msg.Metadata(
            sequence=Msg.Metadata.SequencePair(stream=stream_seq, consumer=self._delivered),
            num_pending=pending,
            num_delivered=1,
            timestamp=datetime.datetime.now(datetime.timezone.utc),
            stream="KV_CONFIG",
            consumer="fake",
        )
        headers = {"KV-Operation": op} if op else None
        await self._callback(Msg(None, subject=f"$KV.CONFIG.{key}", data=value, headers=headers, _metadata=metadata))


class _FakeJetStream:
    def __init__(self) -> None:
        self._timeout = 5.0
        self._prefix = "$JS.API"
        self.subscriptions: list[_FakeSubscription] = []
        self.pending_by_subject: dict[str, int] = {}

    async def subscribe(self, subject: str, **kwargs) -> _FakeSubscription:
        sub = _FakeSubscription(subject, kwargs["cb"])
        sub._pending = self.pending_by_subject.get(subject, 0)
        self.subscriptions.append(sub)
        return sub


async def _initial(watcher) -> list[KeyValue.Entry]:
    entries = []
    while True:
        item = await watcher.updates(timeout=2.0)
        if item is None:
            return entries
        entries.append(item)


async def main() -> None:
    js = _FakeJetStream()
    kv = KeyValue(name="CONFIG", stream="KV_CONFIG", pre="$KV.CONFIG.", js=js, direct=False)

    # Two ordinary key groups: the administrator is only approved for config.team.
    team_permission = KeyWatchPermission("config.team", description="team administrators")
    # The fake server reports these snapshot counts when the watches are created.
    js.pending_by_subject["$KV.CONFIG.config.team.>"] = 2
    js.pending_by_subject["$KV.CONFIG.>"] = 3

    team_watch = await kv.watch(">", permission=team_permission)
    operations_watch = await kv.watch(">")

    team_sub, ops_sub = js.subscriptions

    # Initial snapshot. The fake deliberately sends an out-of-scope key to the
    # restricted subscription to prove the client boundary also filters.
    await team_sub.deliver("config.other.x", b"ops-x-1", pending=2, stream_seq=3)
    await team_sub.deliver("config.team.a", b"team-a-1", pending=1, stream_seq=1)
    await team_sub.deliver("config.team.b", b"team-b-1", pending=0, stream_seq=2)

    await ops_sub.deliver("config.team.a", b"team-a-1", pending=2, stream_seq=1)
    await ops_sub.deliver("config.other.x", b"ops-x-1", pending=1, stream_seq=3)
    await ops_sub.deliver("config.team.b", b"team-b-1", pending=0, stream_seq=2)

    team_initial = await _initial(team_watch)
    ops_initial = await _initial(operations_watch)
    print("restricted subscription:", team_sub.subject)
    print("initial for team admin:", [(e.key, e.value) for e in team_initial])
    print("initial for full observer:", [(e.key, e.value) for e in ops_initial])

    # Later live updates. Only the approved prefix reaches the restricted watcher.
    await team_sub.deliver("config.team.a", b"team-a-2", pending=0, stream_seq=4)
    await team_sub.deliver("config.other.x", b"ops-x-2", pending=0, stream_seq=5)
    await ops_sub.deliver("config.team.a", b"team-a-2", pending=0, stream_seq=4)
    await ops_sub.deliver("config.other.x", b"ops-x-2", pending=0, stream_seq=5)

    update = await team_watch.updates(timeout=1.0)
    print("live update for team admin:", update.key, update.value)

    ops_team = await operations_watch.updates(timeout=1.0)
    ops_other = await operations_watch.updates(timeout=1.0)
    print("live update for full observer:", ops_team.key, ops_team.value, "/", ops_other.key, ops_other.value)

    # Revocation closes only the subscription created with this permission.
    await team_permission.revoke()
    print("team watcher unsubscribed:", team_sub.unsubscribed)
    print("full observer still subscribed:", ops_sub.unsubscribed == 0)

    # The full observer remains usable after the other permission is withdrawn.
    await ops_sub.deliver("config.team.c", b"team-c-1", pending=0, stream_seq=6)
    remaining = await operations_watch.updates(timeout=1.0)
    print("full observer after revocation:", remaining.key, remaining.value)

    await operations_watch.stop()
    team_permission.revoke()


if __name__ == "__main__":
    asyncio.run(main())
