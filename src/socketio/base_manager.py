import itertools
import logging
import json
from dataclasses import dataclass, field

from bidict import bidict, ValueDuplicationError

default_logger = logging.getLogger('socketio')

# member states returned by a restricted room observation
OBSERVATION_MEMBER_ACTIVE = 'active'
OBSERVATION_MEMBER_DISCONNECTING = 'disconnecting'
OBSERVATION_MEMBER_GONE = 'gone'

# states of an observation
OBSERVATION_VALID = 'valid'
OBSERVATION_STALE = 'stale'


@dataclass
class Observation:
    """A restricted, time-bounded view of a room.

    An observation is returned to an administrator that is only allowed to
    inspect a subset of the room members. It acts as a credential: the member
    lists captured here only describe the room at the time the observation was
    taken. Once the administrator scope is updated the observation becomes
    stale and any operation submitted with it is rejected.
    """
    token: str
    admin_id: str
    namespace: str
    room: str
    scope: tuple
    version: int
    active: list = field(default_factory=list)
    disconnecting: list = field(default_factory=list)
    gone: list = field(default_factory=list)
    state: str = OBSERVATION_VALID

    @property
    def members(self):
        """All the members visible in this observation, in any state."""
        return self.active + self.disconnecting + self.gone

    @property
    def is_stale(self):
        """True when the administrator scope changed after this observation."""
        return self.state == OBSERVATION_STALE

    def as_dict(self):
        return {
            'token': self.token,
            'admin_id': self.admin_id,
            'namespace': self.namespace,
            'room': self.room,
            'state': self.state,
            'active': list(self.active),
            'disconnecting': list(self.disconnecting),
            'gone': list(self.gone),
        }


class BaseManager:
    def __init__(self):
        self.logger = None
        self.server = None
        self.rooms = {}  # self.rooms[namespace][room][sio_sid] = eio_sid
        self.eio_to_sid = {}
        self.callbacks = {}
        self.pending_connect = {}
        self.pending_disconnect = {}
        # administrator scopes and the restricted observations built on them
        self.admin_scopes = {}
        self.scope_versions = {}
        self.observations = {}
        self._observation_counter = itertools.count(1)
        self.json = json

    def set_server(self, server):
        self.server = server
        self.json = self.server.packet_class.json  # use the global JSON module

    def initialize(self):
        """Invoked before the first request is received. Subclasses can add
        their initialization code here.
        """
        pass

    def get_namespaces(self):
        """Return an iterable with the active namespace names."""
        return self.rooms.keys()

    def get_participants(self, namespace, room):
        """Return an iterable with the active participants in a room.

        Note that in a multi-server scenario this method only returns the
        participants connect to the server in which the method is called. There
        is currently no functionality to assemble a complete list of users
        across multiple servers.
        """
        ns = self.rooms.get(namespace, {})
        if hasattr(room, '__len__') and not isinstance(room, str):
            participants = ns[room[0]]._fwdm.copy() if room[0] in ns else {}
            for r in room[1:]:
                participants.update(ns[r]._fwdm if r in ns else {})
        else:
            participants = ns[room]._fwdm.copy() if room in ns else {}
        yield from participants.items()

    def pre_connect(self, eio_sid, namespace):
        """Register a client connection to a namespace.

        The client is initially marked as pre-connected and later updated to
        fully connected once it passes authentication in the connect handler.
        """
        sid = self.server.eio.generate_id()
        try:
            self.basic_enter_room(sid, namespace, None, eio_sid=eio_sid)
        except ValueDuplicationError:
            # already connected
            return None
        self.basic_enter_room(sid, namespace, sid, eio_sid=eio_sid)
        if namespace not in self.pending_connect:  # pragma: no branch
            self.pending_connect[namespace] = []
        self.pending_connect[namespace].append(sid)
        return sid

    def connect(self, sid, namespace):
        """Register a connected client as fully connected.

        This marks the client as having passed authentication.
        """
        if not self.is_pre_connected(sid, namespace):
            # the client has not been pre-connected, this is a complete
            # connection attempt, and sid is actually eio_sid
            sid = self.pre_connect(sid, namespace)
        if namespace in self.pending_connect and \
                sid in self.pending_connect[namespace]:  # pragma: no branch
            self.pending_connect[namespace].remove(sid)
            if len(self.pending_connect[namespace]) == 0:  # pragma: no branch
                del self.pending_connect[namespace]
        return sid

    def is_pre_connected(self, sid, namespace):
        if namespace not in self.pending_connect or \
                sid not in self.pending_connect[namespace]:
            return False
        try:
            return self.rooms[namespace][None][sid] is not None
        except KeyError:  # pragma: no cover
            pass
        return False  # pragma: no cover

    def is_connected(self, sid, namespace):
        if (
            namespace in self.pending_connect
            and sid in self.pending_connect[namespace]
        ) or (
            namespace in self.pending_disconnect
            and sid in self.pending_disconnect[namespace]
        ):
            # the client is in the process of connecting or disconnecting
            return False
        try:
            return self.rooms[namespace][None][sid] is not None
        except KeyError:
            pass
        return False

    def sid_from_eio_sid(self, eio_sid, namespace):
        try:
            return self.rooms[namespace][None]._invm[eio_sid]
        except KeyError:
            pass

    def eio_sid_from_sid(self, sid, namespace):
        if namespace in self.rooms:
            return self.rooms[namespace][None].get(sid)

    def pre_disconnect(self, sid, namespace):
        """Put the client in the to-be-disconnected list.

        This allows the client data structures to be present while the
        disconnect handler is invoked, but still recognize the fact that the
        client is soon going away.
        """
        if namespace not in self.pending_disconnect:
            self.pending_disconnect[namespace] = []
        self.pending_disconnect[namespace].append(sid)
        return self.rooms[namespace][None].get(sid)

    def basic_disconnect(self, sid, namespace, **kwargs):
        if namespace not in self.rooms:
            return
        rooms = []
        for room_name, room in self.rooms[namespace].copy().items():
            if sid in room:
                rooms.append(room_name)
        for room in rooms:
            self.basic_leave_room(sid, namespace, room)
        if sid in self.callbacks:
            del self.callbacks[sid]
        if namespace in self.pending_connect and \
                sid in self.pending_connect[namespace]:
            self.pending_connect[namespace].remove(sid)
            if len(self.pending_connect[namespace]) == 0:  # pragma: no branch
                del self.pending_connect[namespace]
        if namespace in self.pending_disconnect and \
                sid in self.pending_disconnect[namespace]:
            self.pending_disconnect[namespace].remove(sid)
            if len(self.pending_disconnect[namespace]) == 0:
                del self.pending_disconnect[namespace]

    def is_sid_room(self, namespace, room):
        return room in self.rooms.get(namespace, {}).get(None, {})

    def basic_enter_room(self, sid, namespace, room, eio_sid=None):
        if eio_sid is None and namespace not in self.rooms:
            raise ValueError('sid is not connected to requested namespace')
        if sid != room and self.is_sid_room(namespace, room):
            raise ValueError('cannot enter a sid room')
        if namespace not in self.rooms:
            self.rooms[namespace] = {}
        if room not in self.rooms[namespace]:
            self.rooms[namespace][room] = bidict()
        if eio_sid is None:
            eio_sid = self.rooms[namespace][None][sid]
        self.rooms[namespace][room][sid] = eio_sid

    def basic_leave_room(self, sid, namespace, room):
        try:
            del self.rooms[namespace][room][sid]
            if len(self.rooms[namespace][room]) == 0:
                del self.rooms[namespace][room]
                if len(self.rooms[namespace]) == 0:
                    del self.rooms[namespace]
        except KeyError:
            pass

    def basic_close_room(self, room, namespace):
        if self.is_sid_room(namespace, room):
            raise ValueError('cannot close a sid room')
        try:
            for sid, _ in self.get_participants(namespace, room):
                self.basic_leave_room(sid, namespace, room)
        except KeyError:  # pragma: no cover
            pass

    def get_rooms(self, sid, namespace):
        """Return the rooms a client is in."""
        r = []
        try:
            for room_name, room in self.rooms[namespace].items():
                if room_name is not None and sid in room:
                    r.append(room_name)
        except KeyError:
            pass
        return r

    def set_admin_scope(self, admin_id, member_sids):
        """Define the room members an administrator is allowed to observe.

        ``member_sids`` is the complete list of sids the administrator can
        see. Updating the scope invalidates every observation previously
        issued to this administrator, so that credentials describing an older
        list cannot be used to submit further operations.
        """
        scope = tuple(member_sids)
        self.admin_scopes[admin_id] = scope
        version = self.scope_versions.get(admin_id, 0) + 1
        self.scope_versions[admin_id] = version
        for observation in self.observations.values():
            if observation.admin_id == admin_id and \
                    observation.version != version:
                observation.state = OBSERVATION_STALE
        return version

    def get_admin_scope(self, admin_id):
        """Return the current observation scope of an administrator."""
        return list(self.admin_scopes.get(admin_id, ()))

    def observe_room(self, admin_id, namespace, room):
        """Issue a restricted observation of a room for an administrator.

        Only the sids in the administrator's current scope are exposed. Each
        visible sid is classified as:

        - ``active``: still connected and operable,
        - ``disconnecting``: in the pending disconnect list,
        - ``gone``: already removed from the room.

        The returned :class:`Observation` is a credential bound to the scope
        version at observation time. Business message dispatch is not affected
        by this method and keeps using the full, original participant list.
        """
        if admin_id not in self.admin_scopes:
            raise ValueError('administrator has no observation scope')
        scope = self.admin_scopes[admin_id]
        version = self.scope_versions[admin_id]
        observation = self._build_observation(
            admin_id, namespace, room, scope, version)
        self.observations[observation.token] = observation
        return observation

    def refresh_observation(self, token):
        """Re-evaluate an observation against the current room state.

        Refreshing keeps the same credential token. If the administrator scope
        changed since the observation was issued the credential is stale and
        the refresh is rejected.
        """
        observation = self._get_observation(token)
        if observation.is_stale:
            return observation
        refreshed = self._build_observation(
            observation.admin_id, observation.namespace, observation.room,
            observation.scope, observation.version)
        observation.active = refreshed.active
        observation.disconnecting = refreshed.disconnecting
        observation.gone = refreshed.gone
        return observation

    def submit_observation_action(self, token, sid):
        """Validate an operation submitted with an observation credential.

        Returns ``True`` only when the observation is still backed by the
        current administrator scope and the target sid is still active. A stale
        observation or a target that is disconnecting or gone is rejected.
        """
        observation = self._get_observation(token)
        if observation.is_stale:
            return False
        return sid in observation.active

    def close_observation(self, token):
        """Revoke an observation credential."""
        self.observations.pop(token, None)

    def _get_observation(self, token):
        try:
            return self.observations[token]
        except KeyError:
            raise ValueError('invalid observation token')

    def _build_observation(self, admin_id, namespace, room, scope, version):
        participants = dict(self.get_participants(namespace, room))
        pending = self.pending_disconnect.get(namespace, [])
        active, disconnecting, gone = [], [], []
        for sid in scope:
            if sid in participants:
                if sid in pending:
                    disconnecting.append(sid)
                else:
                    active.append(sid)
            else:
                gone.append(sid)
        token = f'obs-{next(self._observation_counter)}'
        return Observation(
            token=token, admin_id=admin_id, namespace=namespace, room=room,
            scope=tuple(scope), version=version, active=active,
            disconnecting=disconnecting, gone=gone)

    def _generate_ack_id(self, sid, callback):
        """Generate a unique identifier for an ACK packet."""
        if sid not in self.callbacks:
            self.callbacks[sid] = {0: itertools.count(1)}
        id = next(self.callbacks[sid][0])
        self.callbacks[sid][id] = callback
        return id

    def _get_logger(self):
        """Get the appropriate logger

        Prevents uninitialized servers in write-only mode from failing.
        """

        if self.logger:
            return self.logger
        elif self.server:
            return self.server.logger
        else:
            return default_logger
