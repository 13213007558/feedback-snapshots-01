from unittest import mock

import pytest

from socketio import async_manager
from socketio import packet
from socketio.base_manager import OBSERVATION_VALID


class TestAsyncObservation:
    def setup_method(self):
        id = 0

        def generate_id():
            nonlocal id
            id += 1
            return str(id)

        mock_server = mock.MagicMock()
        mock_server._send_packet = mock.AsyncMock()
        mock_server._send_eio_packet = mock.AsyncMock()
        mock_server.eio.generate_id = generate_id
        mock_server.packet_class = packet.Packet
        self.bm = async_manager.AsyncManager()
        self.bm.set_server(mock_server)
        self.bm.initialize()

    async def _connect_room(self, count=3, room='room'):
        sids = []
        for index in range(count):
            sid = await self.bm.connect(f'eio-{index}', '/')
            await self.bm.enter_room(sid, '/', room)
            sids.append(sid)
        return sids

    async def test_observe_requires_scope(self):
        with pytest.raises(ValueError):
            await self.bm.observe_room('admin', '/', 'room')

    async def test_observe_room_is_restricted_to_scope(self):
        sid1, sid2, sid3 = await self._connect_room()
        await self.bm.set_admin_scope('admin', [sid1, sid2])
        observation = await self.bm.observe_room('admin', '/', 'room')
        assert observation.state == OBSERVATION_VALID
        assert observation.active == [sid1, sid2]
        assert sid3 not in observation.members
        assert [sid for sid, _ in
                self.bm.get_participants('/', 'room')] == [sid1, sid2, sid3]

    async def test_observe_room_classifies_disconnecting_member(self):
        sid1, sid2, _ = await self._connect_room()
        await self.bm.set_admin_scope('admin', [sid1, sid2])
        observation = await self.bm.observe_room('admin', '/', 'room')

        self.bm.pre_disconnect(sid1, '/')
        observation = await self.bm.refresh_observation(observation.token)
        assert observation.active == [sid2]
        assert observation.disconnecting == [sid1]
        assert not await self.bm.submit_observation_action(
            observation.token, sid1)
        assert await self.bm.submit_observation_action(
            observation.token, sid2)

    async def test_observe_room_classifies_removed_member_as_gone(self):
        sid1, sid2, _ = await self._connect_room()
        await self.bm.set_admin_scope('admin', [sid1, sid2])
        observation = await self.bm.observe_room('admin', '/', 'room')

        self.bm.pre_disconnect(sid1, '/')
        await self.bm.disconnect(sid1, '/')
        observation = await self.bm.refresh_observation(observation.token)
        assert observation.gone == [sid1]
        assert observation.active == [sid2]
        assert not await self.bm.submit_observation_action(
            observation.token, sid1)

    async def test_scope_update_invalidates_old_observation(self):
        sid1, sid2, sid3 = await self._connect_room()
        await self.bm.set_admin_scope('admin', [sid1, sid2])
        observation = await self.bm.observe_room('admin', '/', 'room')

        await self.bm.set_admin_scope('admin', [sid2, sid3])
        assert observation.is_stale
        assert not await self.bm.submit_observation_action(
            observation.token, sid2)
        new_observation = await self.bm.observe_room('admin', '/', 'room')
        assert new_observation.active == [sid2, sid3]
        assert await self.bm.submit_observation_action(
            new_observation.token, sid3)

    async def test_invalid_and_closed_observation_token(self):
        sid1, = await self._connect_room(count=1)
        await self.bm.set_admin_scope('admin', [sid1])
        observation = await self.bm.observe_room('admin', '/', 'room')
        with pytest.raises(ValueError):
            await self.bm.refresh_observation('unknown-token')
        await self.bm.close_observation(observation.token)
        with pytest.raises(ValueError):
            await self.bm.refresh_observation(observation.token)
