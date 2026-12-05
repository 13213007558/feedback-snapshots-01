"""Restricted room observation demo.

Three local Socket.IO clients connect to an in-process server and join a
shared room. An administrator is then given a *restricted* observation of the
room: the operations panel only shows the members the administrator is
currently allowed to see, while business messages keep being dispatched with
the original, unfiltered participant list.

The scenario walks through, in order:

1. the clients enter the room,
2. one client starts disconnecting (pending disconnect window),
3. the administrator scope is changed, invalidating the old observation,
4. the disconnecting client is finally removed.

At every step the script compares:

- the member list visible on the operations panel,
- the clients that actually receive a normal business message,
- whether an operation carried by an old observation is still accepted.

The demo uses the Engine.IO long-polling transport driven directly through
the WSGI interface (see ``inprocess_client.py``), so it needs no open port and
can run inside restricted sandboxes.
"""
import json

import socketio

from examples.observation.inprocess_client import InProcessClient
from socketio.base_manager import OBSERVATION_STALE


def panel_view(observation):
    """Render the operations panel view of an observation."""
    return {
        'state': observation.state,
        'active': list(observation.active),
        'disconnecting': list(observation.disconnecting),
        'gone': list(observation.gone),
    }


def main():
    # the in-process polling clients answer pings manually, so the background
    # client monitoring task is disabled to keep the demo deterministic
    sio = socketio.Server(async_mode='threading', monitor_clients=False)
    app = socketio.WSGIApp(sio)

    @sio.event
    def enter_room(sid, data):
        sio.enter_room(sid, data)

    # Step 1: three local clients connect and enter the same room.
    client_a = InProcessClient(sio, app)
    client_b = InProcessClient(sio, app)
    client_c = InProcessClient(sio, app)
    sid_a = client_a.connect()
    sid_b = client_b.connect()
    sid_c = client_c.connect()
    clients = {sid_a: client_a, sid_b: client_b, sid_c: client_c}
    for client in clients.values():
        client.emit('enter_room', 'support')

    print('1) room joined by three clients:')
    print('   full room roster:',
          [sid for sid, _ in sio.manager.get_participants('/', 'support')])

    # The administrator may only watch clients A and B; C exists but is hidden.
    sio.manager.set_admin_scope('admin-1', [sid_a, sid_b])
    observation = sio.manager.observe_room('admin-1', '/', 'support')
    print('   panel view for admin-1:', json.dumps(panel_view(observation)))
    assert observation.active == [sid_a, sid_b]
    assert sid_c not in observation.members

    # Business messages still use the original roster: all three receive it.
    sio.emit('business', 'first dispatch', room='support')
    recipients = []
    for sid, client in clients.items():
        if client.receive_all():
            recipients.append(sid)
    print('   business message received by:', recipients)
    assert recipients == [sid_a, sid_b, sid_c]

    # Step 2: client A starts disconnecting; the data structures are kept while
    # the disconnect handler runs, but the sid is marked as pending.
    sio.manager.pre_disconnect(sid_a, '/')
    observation = sio.manager.refresh_observation(observation.token)
    print('\n2) client A is disconnecting:')
    print('   panel view:', json.dumps(panel_view(observation)))
    assert observation.active == [sid_b]
    assert observation.disconnecting == [sid_a]
    # an operation against a disconnecting member must be refused
    assert sio.manager.submit_observation_action(
        observation.token, sid_a) is False
    assert sio.manager.submit_observation_action(
        observation.token, sid_b) is True

    # Step 3: the administrator is replaced by a narrower scope (only B).
    sio.manager.set_admin_scope('admin-1', [sid_b])
    print('\n3) administrator scope updated to B only:')
    print('   old observation state:', observation.state)
    assert observation.state == OBSERVATION_STALE
    # the old credential cannot submit any operation anymore, even against B
    assert sio.manager.submit_observation_action(
        observation.token, sid_b) is False

    # a fresh observation reflects the new scope
    new_observation = sio.manager.observe_room('admin-1', '/', 'support')
    print('   new panel view:', json.dumps(panel_view(new_observation)))
    assert new_observation.active == [sid_b]
    assert sid_a not in new_observation.members  # no longer in scope
    assert sio.manager.submit_observation_action(
        new_observation.token, sid_b) is True

    # Step 4: client A disconnect completes and is removed from the room.
    sio.manager.disconnect(sid_a, '/')
    new_observation = sio.manager.refresh_observation(new_observation.token)
    print('\n4) client A finally removed:')
    print('   panel view:', json.dumps(panel_view(new_observation)))
    assert new_observation.gone == []
    assert new_observation.active == [sid_b]

    # an observation taken while A was still in scope now reports it as gone
    sio.manager.set_admin_scope('admin-2', [sid_a, sid_b])
    after_removal = sio.manager.observe_room('admin-2', '/', 'support')
    print('   admin-2 panel view:', json.dumps(panel_view(after_removal)))
    assert after_removal.gone == [sid_a]
    assert after_removal.active == [sid_b]

    # Final business dispatch: original rules again, B and C still connected.
    sio.emit('business', 'second dispatch', room='support')
    recipients = []
    for sid, client in clients.items():
        if client.receive_all():
            recipients.append(sid)
    print('   business message received by:', recipients)
    assert recipients == [sid_b, sid_c]

    # the stale credential from step 2 is still rejected
    assert sio.manager.submit_observation_action(
        observation.token, sid_b) is False
    print('\nConclusion: the panel only exposes the scoped members and tracks '
          'active/disconnecting/gone states;')
    print('business dispatch keeps the original roster and stale observation '
          'credentials cannot operate.')

    sio.shutdown()


if __name__ == '__main__':
    main()
