# channel.py
#
# Support for a message passing channel that can send bytes or pickled
# Python objects on a stream.  Compatible with the Connection class in the
# multiprocessing module, but rewritten for a purely asynchronous runtime.

__all__ = ['Channel', 'Connection', 'AuthenticationError',
           'PurposeRequest', 'PurposeGrant',
           'ServicePurposeError', 'PurposeDenied', 'LicenseQueryUnavailable',
           'PurposeProtocolError',
           'AccessRecord', 'AccessLedger']

# -- Standard Library

import os
import pickle
import struct
import hmac
import itertools
import time
import multiprocessing.connection as mpc
import logging

log = logging.getLogger(__name__)

# -- Curio

from . import socket
from .errors import CurioError, TaskTimeout
from .io import StreamBase, FileStream
from . import thread
from .time import timeout_after, sleep

# Authentication parameters (copied from multiprocessing)

AUTH_MESSAGE_LENGTH = mpc.MESSAGE_LENGTH    # 20
try:
    # Python 3.12+
    CHALLENGE = mpc._CHALLENGE              # b'#CHALLENGE#'
    WELCOME = mpc._WELCOME                  # b'#WELCOME#'
    FAILURE = mpc._FAILURE                  # b'#FAILURE#'
except AttributeError:
    # Python 3.7-3.11
    CHALLENGE = mpc.CHALLENGE               # b'#CHALLENGE#'
    WELCOME = mpc.WELCOME                   # b'#WELCOME#'
    FAILURE = mpc.FAILURE                   # b'#FAILURE#'

# Second-stage "service purpose" protocol markers.  This stage runs only
# after the Channel authentication handshake has succeeded.  The markers are
# carried as ordinary length-prefixed Channel messages and make the two
# decision segments (identity vs. service entitlement) distinguishable on
# the wire and in logs.
PURPOSE_REQUEST = b'#PURPOSE#'
PURPOSE_GRANTED = b'#PURPOSE_OK#'
PURPOSE_DENIED = b'#PURPOSE_DENIED#'
PURPOSE_UNAVAILABLE = b'#PURPOSE_UNAVAILABLE#'

# Outcome labels used by AccessLedger records and log lines.  They are the
# stable vocabulary an on-call operator uses to tell which segment rejected
# a connection.
OUTCOME_AUTHENTICATED = 'authenticated'
OUTCOME_AUTH_FAILED = 'authentication_failed'
OUTCOME_AUTH_TIMEOUT = 'authentication_timeout'
OUTCOME_GRANTED = 'purpose_granted'
OUTCOME_PURPOSE_DENIED = 'purpose_denied'
OUTCOME_LICENSE_UNAVAILABLE = 'license_unavailable'
OUTCOME_PURPOSE_PROTOCOL_ERROR = 'purpose_protocol_error'
OUTCOME_PURPOSE_TIMEOUT = 'purpose_timeout'
OUTCOME_PURPOSE_ERROR = 'purpose_check_error'

STAGE_AUTHENTICATION = 'authentication'
STAGE_PURPOSE = 'purpose'
STAGE_SERVICE = 'service'

CLOSED_BY_GATE = 'channel_gate'
CLOSED_BY_SERVICE = 'service'


class ConnectionError(CurioError):
    pass


class AuthenticationError(ConnectionError):
    '''Raised when the first-stage Channel identity handshake fails.'''
    stage = STAGE_AUTHENTICATION
    outcome = OUTCOME_AUTH_FAILED


class ServicePurposeError(ConnectionError):
    '''
    Base class for second-stage failures: the peer already passed Channel
    authentication, but the requested service purpose could not be confirmed.
    '''
    stage = STAGE_PURPOSE
    outcome = OUTCOME_PURPOSE_ERROR

    def __init__(self, message='', *, purpose=None, client=None,
                 client_kind=None, reason=None):
        super().__init__(message)
        self.purpose = purpose
        self.client = client
        self.client_kind = client_kind
        self.reason = reason


class PurposeDenied(ServicePurposeError):
    '''
    The authenticated client is not allowed to use the requested service
    purpose (for example the license/entitlement query returned a denial).
    The Channel gate owns closing the connection after this result.
    '''
    outcome = OUTCOME_PURPOSE_DENIED


class LicenseQueryUnavailable(ServicePurposeError):
    '''
    The license/permission query backing the purpose check could not be
    completed (temporary backend outage, timeout, etc.).  The gate fails
    closed: the connection is refused even though the client authenticated.
    '''
    outcome = OUTCOME_LICENSE_UNAVAILABLE


class PurposeProtocolError(ServicePurposeError):
    '''The second-stage purpose exchange was malformed or unreadable.'''
    outcome = OUTCOME_PURPOSE_PROTOCOL_ERROR


class PurposeRequest(object):
    '''
    Client-declared service purpose for the optional second check.

    *client_id* is the stable identity of the calling internal client and
    *client_kind* is its class (for example ``archive-worker`` versus
    ``catalog-reader``).  *purpose* names the service use being requested
    (for example ``archive``).  The object is pickled across the Channel.
    '''

    __slots__ = ('client_id', 'purpose', 'client_kind', 'detail')

    def __init__(self, client_id, purpose, client_kind='', detail=''):
        self.client_id = client_id
        self.purpose = purpose
        self.client_kind = client_kind
        self.detail = detail

    def __repr__(self):
        return (f'PurposeRequest(client_id={self.client_id!r}, '
                f'purpose={self.purpose!r}, client_kind={self.client_kind!r})')

    def __eq__(self, other):
        if not isinstance(other, PurposeRequest):
            return NotImplemented
        return (self.client_id, self.purpose, self.client_kind, self.detail) == (
            other.client_id, other.purpose, other.client_kind, other.detail)

    def __hash__(self):
        return hash((self.client_id, self.purpose, self.client_kind, self.detail))

    def to_dict(self):
        return {'client_id': self.client_id, 'purpose': self.purpose,
                'client_kind': self.client_kind, 'detail': self.detail}


class PurposeGrant(object):
    '''Optional positive result returned by a purpose authorizer.'''

    __slots__ = ('allowed', 'reason')

    def __init__(self, allowed=True, reason=''):
        self.allowed = bool(allowed)
        self.reason = reason

    def __repr__(self):
        return f'PurposeGrant(allowed={self.allowed!r}, reason={self.reason!r})'


def _format_peer(addr):
    if addr is None:
        return 'unknown'
    if isinstance(addr, (tuple, list)):
        return ':'.join(str(part) for part in addr)
    return str(addr)


class AccessRecord(object):
    '''
    Outcome record for one accepted Channel connection.  The same record is
    updated as the connection moves through authentication, the optional
    purpose check, delivery to the service function and finally close.

    ``connection`` holds the actual :class:`Connection` object that the gate
    handed to the service (or ``None`` when the connection was rejected before
    delivery).  It is intentionally excluded from :meth:`to_dict` so the
    record stays JSON serializable.
    '''

    __slots__ = ('seq', 'connection_id', 'peer', 'stage', 'outcome',
                 'client_id', 'purpose', 'client_kind', 'reason',
                 'closed_by', 'final_state', 'delivered_to_service',
                 'started_at', 'ended_at', 'connection', 'business_result')

    def __init__(self, seq, peer):
        self.seq = seq
        self.connection_id = f'conn-{seq:03d}'
        self.peer = peer
        self.stage = STAGE_AUTHENTICATION
        self.outcome = None
        self.client_id = None
        self.purpose = None
        self.client_kind = None
        self.reason = None
        self.closed_by = None
        self.final_state = None
        self.delivered_to_service = False
        self.started_at = time.time()
        self.ended_at = None
        self.connection = None
        self.business_result = None

    def to_dict(self):
        return {
            'seq': self.seq,
            'connection_id': self.connection_id,
            'peer': self.peer,
            'stage': self.stage,
            'outcome': self.outcome,
            'client_id': self.client_id,
            'client_kind': self.client_kind,
            'purpose': self.purpose,
            'reason': self.reason,
            'closed_by': self.closed_by,
            'final_state': self.final_state,
            'delivered_to_service': self.delivered_to_service,
            'started_at': self.started_at,
            'ended_at': self.ended_at,
            'business_result': self.business_result,
            'connection_repr': repr(self.connection) if self.connection is not None else None,
        }

    def __repr__(self):
        return (f'<AccessRecord {self.connection_id} peer={self.peer} '
                f'stage={self.stage} outcome={self.outcome} '
                f'final={self.final_state}>')


class AccessLedger(object):
    '''
    In-process record of Channel access decisions and connection lifetimes.

    Pass an instance as ``audit=`` to :meth:`Channel.accept` to capture, for
    every connection attempt: which check rejected it (authentication versus
    service purpose/license), who closed it, whether the service function
    actually received the connection, and the connection's final state.

    The ledger is synchronous state updated from the curio task running the
    accept loop; it performs no I/O itself.
    '''

    def __init__(self):
        self.records = []
        self._seq = itertools.count(1)
        self._by_connection = {}

    def begin(self, peer):
        record = AccessRecord(next(self._seq), _format_peer(peer))
        self.records.append(record)
        return record

    def record_stage(self, record, stage, outcome, **fields):
        record.stage = stage
        record.outcome = outcome
        for name, value in fields.items():
            if hasattr(record, name) and value is not None:
                setattr(record, name, value)
        return record

    def record_rejection(self, record, *, stage, outcome, reason=None,
                         client_id=None, purpose=None, client_kind=None,
                         closed_by=CLOSED_BY_GATE):
        record.stage = stage
        record.outcome = outcome
        record.reason = reason
        record.client_id = client_id or record.client_id
        record.purpose = purpose or record.purpose
        record.client_kind = client_kind or record.client_kind
        record.closed_by = closed_by
        record.final_state = outcome
        record.ended_at = time.time()
        return record

    def mark_delivered(self, record, connection, request=None):
        record.delivered_to_service = True
        record.stage = STAGE_SERVICE
        record.outcome = OUTCOME_GRANTED
        record.connection = connection
        if request is not None:
            record.client_id = request.client_id
            record.client_kind = request.client_kind
            record.purpose = request.purpose
        self._by_connection[id(connection)] = record
        return record

    def mark_closed(self, record_or_connection, *, closed_by=CLOSED_BY_SERVICE,
                    final_state=None, business_result=None):
        if isinstance(record_or_connection, Connection):
            record = self._by_connection.get(id(record_or_connection))
            if record is None:
                return None
        else:
            record = record_or_connection
        if business_result is not None:
            record.business_result = business_result
        record.closed_by = closed_by
        if final_state is not None:
            record.final_state = final_state
        elif record.final_state is None or record.final_state == OUTCOME_GRANTED:
            record.final_state = f'closed_by_{closed_by}'
        record.ended_at = record.ended_at or time.time()
        return record

    def note_business_result(self, connection, result):
        record = self._by_connection.get(id(connection))
        if record is not None:
            record.business_result = result
        return record

    def track_close(self, connection, record=None, *, owner=CLOSED_BY_SERVICE):
        '''
        Wrap *connection*'s ``close()`` so the ledger records the terminal
        state even if the service handler closes the connection through a
        context manager or an explicit ``await c.close()``.  Ownership of a
        delivered connection belongs to the service caller.
        '''
        if record is None:
            record = self._by_connection.get(id(connection))
        original_close = connection.close

        async def tracked_close():
            if record is not None and record.ended_at is None:
                self.mark_closed(record, closed_by=owner)
            return await original_close()

        connection.close = tracked_close
        return connection

    def served_connections(self):
        '''The actual Connection objects handed to service functions, in order.'''
        return [record.connection for record in self.records
                if record.delivered_to_service and record.connection is not None]

    def rejected(self, outcome=None):
        return [record for record in self.records
                if not record.delivered_to_service and (outcome is None or record.outcome == outcome)]

    def summary(self):
        counts = {}
        for record in self.records:
            counts[record.outcome or 'unknown'] = counts.get(record.outcome or 'unknown', 0) + 1
        return {'attempts': len(self.records),
                'delivered_to_service': len(self.served_connections()),
                'outcomes': counts}

    def snapshot(self):
        return [record.to_dict() for record in self.records]

    def report(self):
        '''Human-readable, stage-tagged ledger for the on-call operator.'''
        lines = [f'Channel access ledger: {len(self.records)} attempt(s), '
                 f'{len(self.served_connections())} delivered to service']
        for record in self.records:
            lines.append(
                f'  #{record.seq:03d} {record.connection_id} peer={record.peer} '
                f'stage={record.stage} outcome={record.outcome} '
                f'client={record.client_id or "-"} kind={record.client_kind or "-"} '
                f'purpose={record.purpose or "-"} delivered={record.delivered_to_service} '
                f'closed_by={record.closed_by or "-"} final_state={record.final_state or "-"}'
            )
            if record.reason:
                lines.append(f'        reason: {record.reason}')
            if record.business_result is not None:
                lines.append(f'        business: {record.business_result}')
        return '\n'.join(lines)


class Connection(object):
    '''
    A communication channel for sending size-prefixed messages of bytes
    or pickled Python objects.  Must be passed a pair of reader/writer
    streams for performing the underlying communication.
    '''

    def __init__(self, reader, writer):
        assert isinstance(reader, StreamBase) and isinstance(writer, StreamBase)
        self._reader = reader
        self._writer = writer

    @classmethod
    def from_Connection(cls, conn):
        '''
        Creates a channel from a multiprocessing Connection. Note: The
        multiprocessing connection is detached by having its handle set to None.

        This method can be used to make curio talk over Pipes as created by
        multiprocessing.  For example:

              p1, p2 = multiprocessing.Pipe()
              p1 = Connection.from_Connection(p1)
              p2 = Connection.from_Connection(p2)

        '''
        assert isinstance(conn, mpc._ConnectionBase)
        reader = FileStream(open(conn._handle, 'rb', buffering=0))
        writer = FileStream(open(conn._handle, 'wb', buffering=0, closefd=False))
        conn._handle = None
        return cls(reader, writer)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        await self.close()

    def __enter__(self):
        return thread.AWAIT(self.__aenter__())

    def __exit__(self, *args):
        return thread.AWAIT(self.__aexit__(*args))

    async def close(self):
        await self._reader.close()
        if self._reader != self._writer:
            await self._writer.close()

    async def send_bytes(self, buf, offset=0, size=None):
        '''
        Send a buffer of bytes as a single message
        '''
        m = memoryview(buf)
        if m.itemsize > 1:
            m = memoryview(bytes(m))
        n = len(m)
        if offset < 0:
            raise ValueError("offset is negative")
        if n < offset:
            raise ValueError("buffer length < offset")
        if size is None:
            size = n - offset
        elif size < 0:
            raise ValueError("size is negative")
        elif offset + size > n:
            raise ValueError("buffer length < offset + size")

        header = struct.pack('!i', size)
        if size >= 16384:
            await self._writer.write(header)
            await self._writer.write(m[offset:offset + size])
        else:
            msg = header + bytes(m[offset:offset + size])
            await self._writer.write(msg)
        return size

    async def recv_bytes(self, maxlength=None):
        '''
        Receive a message of bytes as a single message.
        '''
        header = await self._reader.read_exactly(4)
        size, = struct.unpack('!i', header)
        if maxlength and size > maxlength:
            raise IOError("Message too large")
        msg = await self._reader.read_exactly(size)
        return msg

    async def recv_bytes_into(self, buf, offset=0):
        '''
        Receive bytes into a writable memory buffer.  The buffer must be large enough to
        hold the message.  The number of bytes received in the message is returned.
        '''
        header = await self._reader.read_exactly(4)
        size, = struct.unpack('!i', header)
        with memoryview(buf).cast('B') as m:
            if size > (len(m) - offset):
                # Message is too large to fit in allotted space
                # Drain the I/O and raise an error
                while size > 0:
                    data = await self._reader.read(size)
                    if not data:
                        break
                    size -= len(data)
                raise IOError('Message is too large to fit')
            nread = await self._reader.readinto(m[offset:offset+size])
            if nread != size:
                raise EOFError('Expected end of data')
            return nread

    async def send(self, obj):
        '''
        Send an arbitrary Python object. Uses pickle to serialize.
        '''
        await self.send_bytes(pickle.dumps(obj, pickle.HIGHEST_PROTOCOL))

    async def recv(self):
        '''
        Receive a Python object. Uses pickle to unserialize.
        '''
        msg = await self.recv_bytes()
        return pickle.loads(msg)

    async def _deliver_challenge(self, authkey):
        message = os.urandom(AUTH_MESSAGE_LENGTH)
        await self.send_bytes(CHALLENGE + message)
        digest = hmac.new(authkey, message, 'md5').digest()
        response = await self.recv_bytes(maxlength=256)
        if response == digest:
            await self.send_bytes(WELCOME)
        else:
            await self.send_bytes(FAILURE)
            raise AuthenticationError('digest received was wrong')

    async def _answer_challenge(self, authkey):
        message = await self.recv_bytes(maxlength=256)
        assert message[:len(CHALLENGE)] == CHALLENGE, f'message = {message!r}'
        message = message[len(CHALLENGE):]
        digest = hmac.new(authkey, message, 'md5').digest()
        await self.send_bytes(digest)
        response = await self.recv_bytes(maxlength=256)

        if response != WELCOME:
            raise AuthenticationError('digest sent was rejected')

    async def authenticate_server(self, authkey):
        await self._deliver_challenge(authkey)
        await self._answer_challenge(authkey)

    async def authenticate_client(self, authkey):
        await self._answer_challenge(authkey)
        await self._deliver_challenge(authkey)

    async def _send_purpose_verdict(self, marker, reason=''):
        payload = marker
        if reason:
            payload += str(reason).encode('utf-8', 'replace')
        await self.send_bytes(payload)

    async def request_service(self, request, *, max_reply=65536):
        '''
        Client half of the optional second check.  Sends a
        :class:`PurposeRequest` over an already authenticated connection and
        waits for the gate verdict.

        Returns *request* when the purpose is granted.  Raises
        :class:`PurposeDenied` for an entitlement refusal and
        :class:`LicenseQueryUnavailable` when the license lookup failed;
        both exceptions carry the requested ``purpose`` and ``client``.
        '''
        if not isinstance(request, PurposeRequest):
            request = PurposeRequest(
                client_id=getattr(request, 'client_id', 'unknown'),
                purpose=getattr(request, 'purpose', str(request)),
                client_kind=getattr(request, 'client_kind', ''))
        message = PURPOSE_REQUEST + pickle.dumps(request, pickle.HIGHEST_PROTOCOL)
        await self.send_bytes(message)
        reply = await self.recv_bytes(maxlength=max_reply)

        if reply == PURPOSE_GRANTED:
            return request

        if reply.startswith(PURPOSE_DENIED):
            reason = reply[len(PURPOSE_DENIED):].decode('utf-8', 'replace')
            raise PurposeDenied(
                f'service purpose {request.purpose!r} refused for client '
                f'{request.client_id!r}: {reason or "denied"}',
                purpose=request.purpose, client=request.client_id,
                client_kind=request.client_kind, reason=reason)

        if reply.startswith(PURPOSE_UNAVAILABLE):
            reason = reply[len(PURPOSE_UNAVAILABLE):].decode('utf-8', 'replace')
            raise LicenseQueryUnavailable(
                f'service purpose {request.purpose!r} could not be confirmed '
                f'for client {request.client_id!r}: {reason or "license query unavailable"}',
                purpose=request.purpose, client=request.client_id,
                client_kind=request.client_kind, reason=reason)

        raise PurposeProtocolError(
            f'unexpected purpose verdict from server: {reply[:32]!r}',
            purpose=request.purpose, client=request.client_id,
            client_kind=request.client_kind, reason='bad verdict marker')

    async def review_purpose(self, purpose_authorizer, *, max_request=65536):
        '''
        Server half of the optional second check.  Reads the client's
        :class:`PurposeRequest`, awaits *purpose_authorizer*
        (``async (PurposeRequest) -> bool | PurposeGrant``) and sends the
        verdict marker.

        The authorizer may raise :class:`PurposeDenied` or
        :class:`LicenseQueryUnavailable`; the matching verdict is sent here
        and the exception is re-raised so the :class:`Channel` gate can record
        the result and close the connection (the gate owns closing at this
        stage).  A falsy/``False`` decision is treated as a denial.  On grant
        returns ``(request, decision)`` and the connection is ready for the
        service function.
        '''
        message = await self.recv_bytes(maxlength=max_request)
        if not message.startswith(PURPOSE_REQUEST):
            await self._send_purpose_verdict(
                PURPOSE_DENIED, 'missing purpose request marker')
            raise PurposeProtocolError(
                'purpose request did not start with PURPOSE_REQUEST marker',
                reason='bad request marker')

        try:
            request = pickle.loads(message[len(PURPOSE_REQUEST):])
        except Exception as exc:
            await self._send_purpose_verdict(
                PURPOSE_DENIED, f'unreadable purpose request: {exc}')
            raise PurposeProtocolError(
                f'purpose request could not be unpickled: {exc}',
                reason=str(exc)) from exc

        if not isinstance(request, PurposeRequest):
            await self._send_purpose_verdict(PURPOSE_DENIED, 'not a PurposeRequest')
            raise PurposeProtocolError(
                'purpose payload is not a PurposeRequest',
                reason=type(request).__name__)

        try:
            decision = await purpose_authorizer(request)
        except PurposeDenied as exc:
            exc.purpose = exc.purpose or request.purpose
            exc.client = exc.client or request.client_id
            exc.client_kind = exc.client_kind or request.client_kind
            await self._send_purpose_verdict(
                PURPOSE_DENIED, exc.reason or str(exc))
            raise
        except LicenseQueryUnavailable as exc:
            exc.purpose = exc.purpose or request.purpose
            exc.client = exc.client or request.client_id
            exc.client_kind = exc.client_kind or request.client_kind
            await self._send_purpose_verdict(
                PURPOSE_UNAVAILABLE, exc.reason or str(exc))
            raise

        allowed = getattr(decision, 'allowed', decision)
        if allowed is False:
            reason = getattr(decision, 'reason', '') or 'purpose not authorized'
            error = PurposeDenied(
                f'purpose {request.purpose!r} denied for client '
                f'{request.client_id!r}: {reason}',
                purpose=request.purpose, client=request.client_id,
                client_kind=request.client_kind, reason=reason)
            await self._send_purpose_verdict(PURPOSE_DENIED, reason)
            raise error

        await self.send_bytes(PURPOSE_GRANTED)
        return request, decision

class Channel(object):
    def __init__(self, address, family=socket.AF_INET, check_address=None):
        self.address = address
        self.family = family
        self.sock = None
        if check_address:
            self.check_address = check_address

    def __repr__(self):
        return f'Channel({self.address!r}, {self.family!r})'

    async def __aenter__(self):
        return self

    async def __aexit__(self, ty, val, tb):
        await self.close()

    def __getstate__(self):
        return (self.address, self.family)

    def __setstate__(self, state):
        self.address, self.family = state
        self.sock = None

    def bind(self):
        self.sock = socket.socket(self.family, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, True)
        self.sock.bind(self.address)
        self.sock.listen(5)
        self.address = self.sock.getsockname()

    def check_address(self, addr):
        return True

    async def accept(self, *, authkey=None, purpose_authorizer=None, audit=None):
        '''
        Accept one Channel connection.

        Stage 1 (always performed when *authkey* is given): the Curio
        challenge/response identity handshake.  Failures at this segment are
        logged as authentication rejections, the gate closes the connection
        and the accept loop keeps waiting.  This is the original
        ``accept(authkey=...)`` behaviour and is unchanged when the new
        optional arguments are omitted.

        Stage 2 (optional, only when *purpose_authorizer* is supplied): after
        authentication the client sends a :class:`PurposeRequest` and
        *purpose_authorizer* (an async callable
        ``(PurposeRequest) -> bool | PurposeGrant``) confirms the service
        purpose, typically via a license/entitlement query.  Denials and
        license-query failures are distinct outcomes; the gate sends the
        matching verdict, closes the connection itself and continues the
        loop.  Only connections that pass both checks are returned to the
        caller (the service function), at which point ownership of the
        :class:`Connection` -- and therefore of closing it -- transfers to
        the service.

        When *audit* is an :class:`AccessLedger`, every attempt is recorded
        with its rejecting stage, outcome, closer and the delivered
        connection's final state.
        '''
        if self.sock is None:
            self.bind()

        while True:
            client, addr = await self.sock.accept()
            if not self.check_address(addr):
                log.warning('Channel connection from %s rejected', addr)
                await client.close()
                del client
                continue

            client_stream = client.as_stream()
            c = Connection(client_stream, client_stream)
            c.address = addr
            record = audit.begin(addr) if audit is not None else None

            # ---- Segment 1: connection authentication (验身) ----
            try:
                async with timeout_after(1):
                    if authkey:
                        await c.authenticate_server(authkey)
            except TaskTimeout:
                log.warning('Channel connection from %s rejected at %s stage: '
                            'authentication timed out', addr, STAGE_AUTHENTICATION)
                if audit is not None:
                    audit.record_rejection(
                        record, stage=STAGE_AUTHENTICATION,
                        outcome=OUTCOME_AUTH_TIMEOUT, reason='handshake timeout',
                        closed_by=CLOSED_BY_GATE)
                    audit.mark_closed(record, closed_by=CLOSED_BY_GATE)
                await c.close()
                del c
                del client_stream
                del client
                continue
            except (AuthenticationError, EOFError) as exc:
                log.warning('Channel connection from %s rejected at %s stage: %s',
                            addr, STAGE_AUTHENTICATION, exc, exc_info=True)
                if audit is not None:
                    audit.record_rejection(
                        record, stage=STAGE_AUTHENTICATION,
                        outcome=OUTCOME_AUTH_FAILED,
                        reason=f'{type(exc).__name__}: {exc}',
                        closed_by=CLOSED_BY_GATE)
                    audit.mark_closed(record, closed_by=CLOSED_BY_GATE)
                await c.close()
                del c
                del client_stream
                del client
                continue

            if audit is not None:
                audit.record_stage(record, STAGE_AUTHENTICATION,
                                   OUTCOME_AUTHENTICATED)

            # No second check requested: preserve the original entry point
            # semantics -- the authenticated connection is delivered directly.
            if purpose_authorizer is None:
                if audit is not None:
                    audit.mark_delivered(record, c)
                    audit.track_close(c, record, owner=CLOSED_BY_SERVICE)
                return c

            # ---- Segment 2: service purpose / license confirmation (用途) ----
            try:
                async with timeout_after(1):
                    request, decision = await c.review_purpose(purpose_authorizer)
            except ServicePurposeError as exc:
                log.warning('Channel connection from %s rejected at %s stage '
                            '(outcome=%s client=%r purpose=%r): %s',
                            addr, STAGE_PURPOSE, exc.outcome, exc.client,
                            exc.purpose, exc)
                if audit is not None:
                    audit.record_rejection(
                        record, stage=STAGE_PURPOSE, outcome=exc.outcome,
                        reason=exc.reason or str(exc), client_id=exc.client,
                        purpose=exc.purpose, client_kind=getattr(exc, 'client_kind', None),
                        closed_by=CLOSED_BY_GATE)
                    audit.mark_closed(record, closed_by=CLOSED_BY_GATE,
                                      final_state=exc.outcome)
                await c.close()
                del c
                del client_stream
                del client
                continue
            except TaskTimeout:
                log.warning('Channel connection from %s rejected at %s stage: '
                            'purpose check timed out', addr, STAGE_PURPOSE)
                if audit is not None:
                    audit.record_rejection(
                        record, stage=STAGE_PURPOSE,
                        outcome=OUTCOME_PURPOSE_TIMEOUT, reason='purpose exchange timeout',
                        closed_by=CLOSED_BY_GATE)
                    audit.mark_closed(record, closed_by=CLOSED_BY_GATE,
                                      final_state=OUTCOME_PURPOSE_TIMEOUT)
                await c.close()
                del c
                del client_stream
                del client
                continue
            except Exception as exc:  # defensive: checker/transport failure must not kill accept loop
                log.warning('Channel connection from %s failed at %s stage: %s',
                            addr, STAGE_PURPOSE, exc, exc_info=True)
                try:
                    await c._send_purpose_verdict(
                        PURPOSE_UNAVAILABLE, f'purpose check error: {exc}')
                except Exception:
                    pass
                if audit is not None:
                    audit.record_rejection(
                        record, stage=STAGE_PURPOSE,
                        outcome=OUTCOME_PURPOSE_ERROR,
                        reason=f'{type(exc).__name__}: {exc}',
                        closed_by=CLOSED_BY_GATE)
                    audit.mark_closed(record, closed_by=CLOSED_BY_GATE,
                                      final_state=OUTCOME_PURPOSE_ERROR)
                await c.close()
                del c
                del client_stream
                del client
                continue

            # Both checks passed.  The gate's responsibility ends here; the
            # service function owns the returned connection and its close.
            log.info('Channel connection from %s admitted to service purpose '
                     '%r for client %r (kind=%r)',
                     addr, request.purpose, request.client_id, request.client_kind)
            if audit is not None:
                audit.mark_delivered(record, c, request)
                audit.track_close(c, record, owner=CLOSED_BY_SERVICE)
            return c

    async def connect(self, *, authkey=None, purpose=None, request=None,
                      client_id=None, client_kind=''):
        '''
        Make an outgoing Channel connection.

        The original ``connect(authkey=...)`` call is unchanged.  For the
        optional two-stage flow pass either *request* (a
        :class:`PurposeRequest`) or the shorthand *purpose* (with optional
        *client_id*/*client_kind*).  After authentication the client performs
        the purpose exchange; :class:`PurposeDenied` or
        :class:`LicenseQueryUnavailable` propagate after the entry closes the
        rejected client connection.  On success the returned
        :class:`Connection` is authenticated and purpose-approved.
        '''
        sock = socket.socket(self.family, socket.SOCK_STREAM)
        await sock.connect(self.address)
        sock_stream = sock.as_stream()
        c = Connection(sock_stream, sock_stream)
        try:
            async with timeout_after(1):
                if authkey:
                    await c.authenticate_client(authkey)
                if purpose is not None or request is not None:
                    if request is None:
                        request = PurposeRequest(
                            client_id=client_id or 'internal-client',
                            purpose=purpose, client_kind=client_kind)
                    await c.request_service(request)
            return c
        except TaskTimeout:
            log.warning('Channel connection to %s timed out', self.address)
            await c.close()
            # Note: Raising an OSError.
            raise TimeoutError("Connection timed out")
        except ServicePurposeError:
            await c.close()
            raise
        return c

    async def close(self):
        if self.sock:
            await self.sock.close()
        self.sock = None
