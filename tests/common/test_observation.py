from unittest import mock

import pytest

from socketio import manager
from socketio import packet
from socketio.base_manager import OBSERVATION_STALE, OBSERVATION_VALID


class TestObservation:
    def setup_method(self):
        id = 0

        def generate_id():
            nonlocal id
            id += 1
            return str(id)

        mock_server = mock.MagicMock()
        mock_server.eio.generate_id = generate_id
        mock_server.packet_class = packet.Packet
        self.bm = manager.Manager()
        self.bm.set_server(mock_server)
        self.bm.initialize()

    def _connect_room(self, count=3, room='room'):
        sids = []
        for index in range(count):
            sid = self.bm.connect(f'eio-{index}', '/')
            self.bm.enter_room(sid, '/', room)
            sids.append(sid)
        return sids

    def test_observe_requires_scope(self):
        with pytest.raises(ValueError):
            self.bm.observe_room('admin', '/', 'room')

    def test_observe_room_is_restricted_to_scope(self):
        sid1, sid2, sid3 = self._connect_room()
        self.bm.set_admin_scope('admin', [sid1, sid2])
        observation = self.bm.observe_room('admin', '/', 'room')
        assert observation.state == OBSERVATION_VALID
        assert observation.active == [sid1, sid2]
        assert observation.disconnecting == []
        assert observation.gone == []
        assert sid3 not in observation.members
        # the full room roster used by business dispatch is untouched
        assert [sid for sid, _ in
                self.bm.get_participants('/', 'room')] == [sid1, sid2, sid3]

    def test_observe_room_classifies_disconnecting_member(self):
        sid1, sid2, _ = self._connect_room()
        self.bm.set_admin_scope('admin', [sid1, sid2])
        observation = self.bm.observe_room('admin', '/', 'room')

        self.bm.pre_disconnect(sid1, '/')
        observation = self.bm.refresh_observation(observation.token)
        assert observation.active == [sid2]
        assert observation.disconnecting == [sid1]
        assert observation.gone == []
        assert not self.bm.submit_observation_action(
            observation.token, sid1)
        assert self.bm.submit_observation_action(observation.token, sid2)

    def test_observe_room_classifies_removed_member_as_gone(self):
        sid1, sid2, _ = self._connect_room()
        self.bm.set_admin_scope('admin', [sid1, sid2])
        observation = self.bm.observe_room('admin', '/', 'room')

        self.bm.pre_disconnect(sid1, '/')
        self.bm.disconnect(sid1, '/')
        observation = self.bm.refresh_observation(observation.token)
        assert observation.active == [sid2]
        assert observation.disconnecting == []
        assert observation.gone == [sid1]
        assert not self.bm.submit_observation_action(
            observation.token, sid1)

    def test_scope_update_invalidates_old_observation(self):
        sid1, sid2, sid3 = self._connect_room()
        self.bm.set_admin_scope('admin', [sid1, sid2])
        observation = self.bm.observe_room('admin', '/', 'room')
        assert observation.version == 1

        self.bm.set_admin_scope('admin', [sid2, sid3])
        assert observation.is_stale
        assert observation.state == OBSERVATION_STALE
        # no operation can be submitted with the stale credential
        assert not self.bm.submit_observation_action(
            observation.token, sid2)
        # refreshing a stale credential is rejected
        assert self.bm.refresh_observation(observation.token).is_stale

        # a new credential describes the new scope and works
        new_observation = self.bm.observe_room('admin', '/', 'room')
        assert new_observation.version == 2
        assert new_observation.active == [sid2, sid3]
        assert self.bm.submit_observation_action(
            new_observation.token, sid3)

    def test_scope_change_of_other_admin_keeps_observation_valid(self):
        sid1, sid2, _ = self._connect_room()
        self.bm.set_admin_scope('admin-1', [sid1])
        self.bm.set_admin_scope('admin-2', [sid2])
        observation = self.bm.observe_room('admin-1', '/', 'room')
        self.bm.set_admin_scope('admin-2', [sid1, sid2])
        assert not observation.is_stale
        assert self.bm.submit_observation_action(
            observation.token, sid1)

    def test_invalid_and_closed_observation_token(self):
        sid1, = self._connect_room(count=1)
        self.bm.set_admin_scope('admin', [sid1])
        observation = self.bm.observe_room('admin', '/', 'room')
        with pytest.raises(ValueError):
            self.bm.refresh_observation('unknown-token')
        with pytest.raises(ValueError):
            self.bm.submit_observation_action('unknown-token', sid1)
        self.bm.close_observation(observation.token)
        with pytest.raises(ValueError):
            self.bm.refresh_observation(observation.token)

    def test_business_emit_ignores_observation_scope(self):
        sid1, sid2, sid3 = self._connect_room()
        self.bm.set_admin_scope('admin', [sid1])
        self.bm.observe_room('admin', '/', 'room')
        self.bm.emit('business', 'data', namespace='/', room='room')
        targets = [call[0][0] for call in
                   self.bm.server._send_eio_packet.call_args_list]
        assert sorted(targets) == sorted(
            [self.bm.eio_sid_from_sid(sid, '/')
             for sid in (sid1, sid2, sid3)])
