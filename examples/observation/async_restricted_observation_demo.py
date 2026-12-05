"""Async version of the restricted room observation demo.

This mirrors ``restricted_observation_demo.py`` but drives the
:class:`socketio.AsyncManager` coroutine interface directly. Three local
clients connect and join a room, an administrator receives a restricted
observation of that room, and the sequence of disconnecting / scope change /
removal is compared against the unfiltered business dispatch.
"""
import json

from unittest import mock

from socketio import async_manager
from socketio import packet
from socketio.base_manager import OBSERVATION_STALE


def panel_view(observation):
    return {
        'state': observation.state,
        'active': list(observation.active),
        'disconnecting': list(observation.disconnecting),
        'gone': list(observation.gone),
    }


async def main():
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

    manager = async_manager.AsyncManager()
    manager.set_server(mock_server)
    manager.initialize()

    # Step 1: three local clients connect and enter the same room.
    sids = []
    for index in range(3):
        sid = await manager.connect(f'eio-{index}', '/')
        await manager.enter_room(sid, '/', 'support')
        sids.append(sid)
    sid_a, sid_b, sid_c = sids
    print('1) room joined by three clients:')
    print('   full room roster:',
          [sid for sid, _ in manager.get_participants('/', 'support')])

    # The administrator may only watch A and B; C is hidden from the panel.
    await manager.set_admin_scope('admin-1', [sid_a, sid_b])
    observation = await manager.observe_room('admin-1', '/', 'support')
    print('   panel view for admin-1:', json.dumps(panel_view(observation)))
    assert observation.active == [sid_a, sid_b]
    assert sid_c not in observation.members

    # Business dispatch ignores the observation scope and uses the full roster.
    await manager.emit('business', 'first dispatch', namespace='/',
                       room='support')
    recipients = sorted(
        call.args[0] for call in mock_server._send_eio_packet.await_args_list
    )
    print('   business message eio targets:', recipients)
    assert recipients == ['eio-0', 'eio-1', 'eio-2']

    # Step 2: A enters the pending disconnect window.
    manager.pre_disconnect(sid_a, '/')
    observation = await manager.refresh_observation(observation.token)
    print('\n2) client A is disconnecting:')
    print('   panel view:', json.dumps(panel_view(observation)))
    assert observation.disconnecting == [sid_a]
    assert observation.active == [sid_b]
    assert await manager.submit_observation_action(
        observation.token, sid_a) is False
    assert await manager.submit_observation_action(
        observation.token, sid_b) is True

    # Step 3: the administrator scope changes, invalidating the credential.
    await manager.set_admin_scope('admin-1', [sid_b])
    print('\n3) administrator scope updated to B only:')
    print('   old observation state:', observation.state)
    assert observation.state == OBSERVATION_STALE
    assert await manager.submit_observation_action(
        observation.token, sid_b) is False
    new_observation = await manager.observe_room('admin-1', '/', 'support')
    print('   new panel view:', json.dumps(panel_view(new_observation)))
    assert new_observation.active == [sid_b]

    # Step 4: A is finally removed from the room.
    await manager.disconnect(sid_a, '/')
    new_observation = await manager.refresh_observation(
        new_observation.token)
    print('\n4) client A finally removed:')
    print('   panel view:', json.dumps(panel_view(new_observation)))
    assert new_observation.active == [sid_b]
    assert new_observation.gone == []

    # an administrator whose scope still lists A now sees it as gone
    await manager.set_admin_scope('admin-2', [sid_a, sid_b])
    after_removal = await manager.observe_room('admin-2', '/', 'support')
    print('   admin-2 panel view:', json.dumps(panel_view(after_removal)))
    assert after_removal.gone == [sid_a]
    assert after_removal.active == [sid_b]

    # the stale credential remains unusable.
    assert await manager.submit_observation_action(
        observation.token, sid_b) is False
    print('\nConclusion: the async panel exposes only scoped members with '
          'active/disconnecting/gone states;')
    print('business dispatch keeps the original roster and stale credentials '
          'cannot operate.')


if __name__ == '__main__':
    import asyncio
    asyncio.run(main())
