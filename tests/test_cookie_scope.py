"""Acceptance coverage for the session cookie attribute record.

Ticket FB-20261205-WORK-57298: two Engine.IO entry points share a cookie
name but use different paths and retention requirements, and dynamic
cookie attributes (for example a path supplied by a callback) can change
after a handshake. The server keeps an optional, value-free record of the
attributes actually written for each session. A later HTTP clearing of the
session marker must build its deletion cookie from that recorded scope,
while the other entry point and sessions opened after the configuration
change keep following their own current decisions.

Both the synchronous WSGI ``Server`` and the asyncio/ASGI
``AsyncServer`` are driven with in-process fake clients (a WSGI
``start_response`` capture and a fake ASGI ``receive``/``send`` pair), so
no network sockets or extra test plugins are required.
"""

import asyncio
import logging
from unittest import mock

import pytest

from engineio import payload
from engineio.async_server import AsyncServer
from engineio.async_socket import AsyncSocket
from engineio.server import Server
from engineio.socket import Socket


HANDSHAKE_QUERY = 'EIO=4&transport=polling'
EPOCH_EXPIRES = 'Thu, 01 Jan 1970 00:00:00 GMT'


class CookieHeader:
    """Parsed ``Set-Cookie`` value with case-insensitive attributes."""

    def __init__(self, header):
        parts = [part.strip() for part in header.split(';')]
        self.name, _, self.value = parts[0].partition('=')
        self.attributes = {}
        for part in parts[1:]:
            if '=' in part:
                key, value = part.split('=', 1)
                self.attributes[key.strip().lower()] = value.strip()
            else:
                self.attributes[part.strip().lower()] = True

    def get(self, name, default=None):
        return self.attributes.get(name.lower(), default)

    def has_flag(self, name):
        return self.attributes.get(name.lower()) is True

    def __contains__(self, name):
        return name.lower() in self.attributes


class ListLogHandler(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.INFO)
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


def set_cookie_headers(headers):
    return [value for name, value in headers if name.lower() == 'set-cookie']


def handshake_sid(body):
    decoded = payload.Payload(encoded_payload=body.decode('utf-8'))
    return decoded.packets[0].data['sid']


def wsgi_handshake(server, query_string=HANDSHAKE_QUERY):
    """Perform a WSGI polling handshake with a fake client."""
    environ = {
        'REQUEST_METHOD': 'GET',
        'QUERY_STRING': query_string,
        'PATH_INFO': '/engine.io/',
        'wsgi.url_scheme': 'http',
        'HTTP_HOST': 'local.test',
        'SERVER_NAME': 'local.test',
        'SERVER_PORT': '80',
    }
    response_headers = []
    status_lines = []

    def start_response(status, headers, exc_info=None):
        status_lines.append(status)
        response_headers.extend(headers)

    result = server.handle_request(environ, start_response)
    body = b''.join(result) if isinstance(result, list) else result
    return status_lines[0], response_headers, body


def write_wsgi_clear(response):
    """Deliver a clear-cookie response through a WSGI start_response call."""
    written_headers = []

    def start_response(status, headers, exc_info=None):
        assert status == response['status']
        written_headers.extend(headers)

    start_response(response['status'], response['headers'])
    return written_headers


async def asgi_handshake(server, query_string=b'EIO=4&transport=polling'):
    """Perform an ASGI polling handshake with a fake client."""
    messages = []

    async def receive():
        return {'type': 'http.request', 'body': b'', 'more_body': False}

    async def send(message):
        messages.append(message)

    scope = {
        'type': 'http',
        'asgi': {'version': '3.0', 'spec_version': '2.3'},
        'http_version': '1.1',
        'method': 'GET',
        'scheme': 'http',
        'path': '/engine.io/',
        'raw_path': b'/engine.io/',
        'query_string': query_string,
        'headers': [(b'host', b'local.test')],
        'server': ('local.test', 80),
        'client': ('127.0.0.1', 12345),
    }
    await server.handle_request(scope, receive, send)
    start = next(message for message in messages
                 if message['type'] == 'http.response.start')
    body = b''.join(
        message.get('body', b'') for message in messages
        if message['type'] == 'http.response.body')
    headers = [
        (name.decode('ascii'), value.decode('ascii'))
        for name, value in start['headers']
    ]
    return headers, body, messages, send


def assert_scope_cleared(clear_header, expected_path, expected_name):
    cookie = clear_header if isinstance(clear_header, CookieHeader) \
        else CookieHeader(clear_header)
    assert cookie.name == expected_name
    assert cookie.get('path') == expected_path
    assert cookie.get('max-age') == '0'
    assert cookie.get('expires') == EPOCH_EXPIRES
    return cookie


def test_sync_handshake_record_matches_written_scope_and_http_clear():
    path_state = {'path': '/console'}
    retention_state = {'max_age': '3600'}
    record_logger = logging.getLogger('tests.cookie_scope.sync')
    record_logger.setLevel(logging.INFO)
    handler = ListLogHandler()
    record_logger.addHandler(handler)
    try:
        # Entry point A: dynamic path + persistent retention via callbacks.
        entry_a = Server(
            monitor_clients=False,
            logger=record_logger,
            cookie={
                'name': 'shared_marker',
                'path': lambda: path_state['path'],
                'Max-Age': lambda: retention_state['max_age'],
                'SameSite': 'Lax',
                'HttpOnly': True,
            },
        )
        # Entry point B: same cookie name, fixed different path and a
        # session-only retention (no Max-Age/Expires).
        entry_b = Server(
            monitor_clients=False,
            logger=record_logger,
            cookie={
                'name': 'shared_marker',
                'path': '/api',
                'SameSite': 'Strict',
            },
        )

        with mock.patch.object(Socket, 'schedule_ping', lambda self: None):
            status_a1, headers_a1, body_a1 = wsgi_handshake(entry_a)
            status_b1, headers_b1, body_b1 = wsgi_handshake(entry_b)

        assert status_a1 == '200 OK'
        assert status_b1 == '200 OK'
        sid_a1 = handshake_sid(body_a1)
        sid_b1 = handshake_sid(body_b1)

        cookie_a1 = CookieHeader(set_cookie_headers(headers_a1)[0])
        cookie_b1 = CookieHeader(set_cookie_headers(headers_b1)[0])
        assert cookie_a1.name == cookie_b1.name == 'shared_marker'
        assert cookie_a1.value == sid_a1
        assert cookie_b1.value == sid_b1
        # The actually written attributes follow the callback values at
        # handshake time.
        assert cookie_a1.get('path') == '/console'
        assert cookie_a1.get('max-age') == '3600'
        assert cookie_a1.get('samesite') == 'Lax'
        assert cookie_a1.has_flag('httponly')
        assert cookie_b1.get('path') == '/api'
        assert cookie_b1.get('samesite') == 'Strict'
        assert 'max-age' not in cookie_b1
        assert 'expires' not in cookie_b1

        # The session carries an optional public record of exactly the
        # resolved scope that was written.
        record_a1 = entry_a.get_cookie_record(sid_a1)
        assert record_a1 == {
            'name': 'shared_marker',
            'path': '/console',
            'Max-Age': '3600',
            'SameSite': 'Lax',
            'HttpOnly': True,
        }
        assert entry_a.cookie_records[sid_a1] is record_a1
        assert entry_a.sockets[sid_a1].cookie_record is record_a1
        record_b1 = entry_b.get_cookie_record(sid_b1)
        assert record_b1['path'] == '/api'
        assert 'Max-Age' not in record_b1

        # The public record log reports attributes only, never the value/sid.
        record_logs = [
            message for message in handler.messages
            if 'Recorded cookie scope' in message
        ]
        assert len(record_logs) == 2
        assert all('/console' in m or '/api' in m for m in record_logs)
        assert all(sid_a1 not in m and sid_b1 not in m for m in record_logs)

        # Dynamic configuration changes after the handshake.
        path_state['path'] = '/console-v2'
        retention_state['max_age'] = '7200'

        # HTTP clear of the old A session: the deletion cookie must reuse the
        # recorded original scope (Path=/console), not the current callback.
        clear_response_a1 = entry_a.clear_cookie_response(sid_a1)
        clear_headers_a1 = write_wsgi_clear(clear_response_a1)
        clear_cookie_a1 = CookieHeader(set_cookie_headers(clear_headers_a1)[0])
        assert_scope_cleared(clear_cookie_a1, '/console', 'shared_marker')
        assert '/console-v2' not in set_cookie_headers(clear_headers_a1)[0]
        # The snapshot record is untouched by the configuration change.
        assert entry_a.get_cookie_record(sid_a1)['path'] == '/console'
        assert entry_a.get_cookie_record(sid_a1)['Max-Age'] == '3600'

        # The other entry point clears with its own recorded scope.
        clear_header_b1 = entry_b.clear_cookie_headers(sid_b1)[0][1]
        clear_cookie_b1 = assert_scope_cleared(
            CookieHeader(clear_header_b1), '/api', 'shared_marker')
        assert clear_cookie_b1.get('samesite') == 'Strict'

        # New sessions on A pick up the current dynamic decision; B stays.
        with mock.patch.object(Socket, 'schedule_ping', lambda self: None):
            _, headers_a2, body_a2 = wsgi_handshake(entry_a)
            _, headers_b2, body_b2 = wsgi_handshake(entry_b)
        sid_a2 = handshake_sid(body_a2)
        sid_b2 = handshake_sid(body_b2)
        cookie_a2 = CookieHeader(set_cookie_headers(headers_a2)[0])
        cookie_b2 = CookieHeader(set_cookie_headers(headers_b2)[0])
        assert cookie_a2.get('path') == '/console-v2'
        assert cookie_a2.get('max-age') == '7200'
        assert cookie_b2.get('path') == '/api'
        assert cookie_b2.get('samesite') == 'Strict'

        clear_a2 = entry_a.clear_cookie_headers(sid_a2)[0][1]
        assert_scope_cleared(CookieHeader(clear_a2), '/console-v2',
                             'shared_marker')
        clear_b2 = entry_b.clear_cookie_headers(sid_b2)[0][1]
        assert_scope_cleared(CookieHeader(clear_b2), '/api', 'shared_marker')

        # Records are isolated per entry point and per session.
        assert set(entry_a.cookie_records) == {sid_a1, sid_a2}
        assert set(entry_b.cookie_records) == {sid_b1, sid_b2}
    finally:
        record_logger.removeHandler(handler)


def test_async_handshake_record_matches_written_scope_and_http_clear():
    asyncio.run(_async_cookie_scope_scenario())


async def _async_cookie_scope_scenario():
    path_state = {'path': '/async-console'}
    entry_a = AsyncServer(
        async_mode='asgi',
        monitor_clients=False,
        cookie={
            'name': 'shared_marker',
            'path': lambda: path_state['path'],
            'Max-Age': '600',
            'SameSite': 'Lax',
        },
    )
    entry_b = AsyncServer(
        async_mode='asgi',
        monitor_clients=False,
        cookie={
            'name': 'shared_marker',
            'path': '/async-api',
        },
    )

    with mock.patch.object(AsyncSocket, 'schedule_ping', lambda self: None):
        headers_a1, body_a1, messages_a1, send_a1 = \
            await asgi_handshake(entry_a)
        headers_b1, body_b1, messages_b1, send_b1 = \
            await asgi_handshake(entry_b)

    sid_a1 = handshake_sid(body_a1)
    sid_b1 = handshake_sid(body_b1)
    cookie_a1 = CookieHeader(set_cookie_headers(headers_a1)[0])
    cookie_b1 = CookieHeader(set_cookie_headers(headers_b1)[0])
    assert cookie_a1.name == cookie_b1.name == 'shared_marker'
    assert cookie_a1.get('path') == '/async-console'
    assert cookie_a1.get('max-age') == '600'
    assert cookie_a1.get('samesite') == 'Lax'
    assert cookie_b1.get('path') == '/async-api'
    assert 'max-age' not in cookie_b1

    assert entry_a.get_cookie_record(sid_a1)['path'] == '/async-console'
    assert entry_b.get_cookie_record(sid_b1)['path'] == '/async-api'

    # Change the callback-provided path after the handshake.
    path_state['path'] = '/async-console-v2'

    # Clear A1 through the real ASGI response adapter and inspect the bytes
    # actually handed to the ASGI send callable.
    clear_response_a1 = entry_a.clear_cookie_response(sid_a1)
    await entry_a._make_response(
        clear_response_a1,
        {
            'REQUEST_METHOD': 'GET',
            'asgi.send': send_a1,
            'asgi.scope': {'type': 'http'},
        })
    clear_start = next(
        message for message in reversed(messages_a1)
        if message['type'] == 'http.response.start')
    clear_headers_a1 = [
        (name.decode('ascii'), value.decode('ascii'))
        for name, value in clear_start['headers']
    ]
    clear_cookie_a1 = CookieHeader(set_cookie_headers(clear_headers_a1)[0])
    assert_scope_cleared(clear_cookie_a1, '/async-console', 'shared_marker')
    assert '/async-console-v2' not in set_cookie_headers(clear_headers_a1)[0]
    assert entry_a.get_cookie_record(sid_a1)['path'] == '/async-console'

    # The second async entry point clears under its own scope.
    clear_b1 = entry_b.clear_cookie_headers(sid_b1)[0][1]
    assert_scope_cleared(CookieHeader(clear_b1), '/async-api',
                         'shared_marker')

    # New async sessions use the current callback decision; B is unchanged.
    with mock.patch.object(AsyncSocket, 'schedule_ping', lambda self: None):
        headers_a2, body_a2, _, _ = await asgi_handshake(entry_a)
        headers_b2, body_b2, _, _ = await asgi_handshake(entry_b)
    sid_a2 = handshake_sid(body_a2)
    sid_b2 = handshake_sid(body_b2)
    cookie_a2 = CookieHeader(set_cookie_headers(headers_a2)[0])
    cookie_b2 = CookieHeader(set_cookie_headers(headers_b2)[0])
    assert cookie_a2.get('path') == '/async-console-v2'
    assert cookie_b2.get('path') == '/async-api'

    clear_a2 = entry_a.clear_cookie_headers(sid_a2)[0][1]
    assert_scope_cleared(CookieHeader(clear_a2), '/async-console-v2',
                         'shared_marker')
    clear_b2 = entry_b.clear_cookie_headers(sid_b2)[0][1]
    assert_scope_cleared(CookieHeader(clear_b2), '/async-api',
                         'shared_marker')

    assert set(entry_a.cookie_records) == {sid_a1, sid_a2}
    assert set(entry_b.cookie_records) == {sid_b1, sid_b2}


def test_string_cookie_config_records_default_scope_and_clears():
    server = Server(monitor_clients=False, cookie='sid')
    with mock.patch.object(Socket, 'schedule_ping', lambda self: None):
        _, headers, body = wsgi_handshake(server)
    sid = handshake_sid(body)
    cookie = CookieHeader(set_cookie_headers(headers)[0])
    assert cookie.name == 'sid'
    assert cookie.get('path') == '/'
    assert cookie.get('samesite') == 'Lax'
    assert server.get_cookie_record(sid) == {
        'name': 'sid', 'path': '/', 'SameSite': 'Lax'}
    clear = CookieHeader(server.clear_cookie_headers(sid)[0][1])
    assert_scope_cleared(clear, '/', 'sid')


def test_clear_cookie_without_record_uses_current_config_or_raises():
    disabled = Server(monitor_clients=False, cookie=None)
    assert disabled._record_sid_cookie('sid') is None
    with pytest.raises(KeyError):
        disabled.generate_clear_cookie(sid='missing')

    # A server with configuration but no recorded session falls back to the
    # current configuration instead of failing the HTTP clear.
    configured = Server(monitor_clients=False, cookie={
        'name': 'fallback', 'path': '/now'})
    clear = CookieHeader(configured.generate_clear_cookie(sid='unknown'))
    assert_scope_cleared(clear, '/now', 'fallback')

    # An explicit record can be supplied directly to the clear builder.
    explicit = {'name': 'explicit', 'path': '/at-issue', 'Max-Age': '10'}
    clear = CookieHeader(configured.generate_clear_cookie(record=explicit))
    assert_scope_cleared(clear, '/at-issue', 'explicit')
    assert clear.get('max-age') == '0'


def test_clear_cookie_preserves_domain_scope_and_single_expiry():
    server = Server(monitor_clients=False, cookie={
        'name': 'scoped',
        'path': '/mount',
        'domain': 'example.com',
        'max-age': '120',
        'Secure': True,
    })
    with mock.patch.object(Socket, 'schedule_ping', lambda self: None):
        _, headers, body = wsgi_handshake(server)
    sid = handshake_sid(body)
    issued = CookieHeader(set_cookie_headers(headers)[0])
    assert issued.get('domain') == 'example.com'
    assert issued.get('max-age') == '120'
    assert issued.has_flag('secure')

    clear_raw = server.clear_cookie_headers(sid)[0][1]
    clear = CookieHeader(clear_raw)
    assert clear.name == 'scoped'
    assert clear.get('path') == '/mount'
    assert clear.get('domain') == 'example.com'
    assert clear.get('max-age') == '0'
    assert clear.get('expires') == EPOCH_EXPIRES
    assert clear.has_flag('secure')
    # The lowercase recorded retention key is replaced, not duplicated.
    assert clear_raw.lower().count('max-age=') == 1
    assert clear_raw.lower().count('expires=') == 1


def test_two_mounted_entry_points_share_name_but_keep_their_scopes():
    from engineio.middleware import WSGIApp

    path_state = {'path': '/mount-a'}
    entry_a = Server(monitor_clients=False, cookie={
        'name': 'io', 'path': lambda: path_state['path'],
        'Max-Age': '1800',
    })
    entry_b = Server(monitor_clients=False, cookie={
        'name': 'io', 'path': '/mount-b',
    })
    app_a = WSGIApp(entry_a, engineio_path='/a-engine')
    app_b = WSGIApp(entry_b, engineio_path='/b-engine')

    def mounted_handshake(app, path):
        environ = {
            'REQUEST_METHOD': 'GET',
            'QUERY_STRING': HANDSHAKE_QUERY,
            'PATH_INFO': path,
            'wsgi.url_scheme': 'http',
            'HTTP_HOST': 'local.test',
        }
        written_headers = []

        def start_response(status, headers, exc_info=None):
            written_headers.extend(headers)

        result = app(environ, start_response)
        return written_headers, b''.join(result)

    with mock.patch.object(Socket, 'schedule_ping', lambda self: None):
        headers_a1, body_a1 = mounted_handshake(app_a, '/a-engine/')
        headers_b1, body_b1 = mounted_handshake(app_b, '/b-engine/')

    sid_a1 = handshake_sid(body_a1)
    sid_b1 = handshake_sid(body_b1)
    cookie_a1 = CookieHeader(set_cookie_headers(headers_a1)[0])
    cookie_b1 = CookieHeader(set_cookie_headers(headers_b1)[0])
    assert cookie_a1.name == cookie_b1.name == 'io'
    assert cookie_a1.get('path') == '/mount-a'
    assert cookie_a1.get('max-age') == '1800'
    assert cookie_b1.get('path') == '/mount-b'

    path_state['path'] = '/mount-a-changed'
    clear_a1 = CookieHeader(entry_a.clear_cookie_headers(sid_a1)[0][1])
    clear_b1 = CookieHeader(entry_b.clear_cookie_headers(sid_b1)[0][1])
    assert_scope_cleared(clear_a1, '/mount-a', 'io')
    assert_scope_cleared(clear_b1, '/mount-b', 'io')

    with mock.patch.object(Socket, 'schedule_ping', lambda self: None):
        headers_a2, _ = mounted_handshake(app_a, '/a-engine/')
        headers_b2, _ = mounted_handshake(app_b, '/b-engine/')
    assert CookieHeader(set_cookie_headers(headers_a2)[0]).get('path') \
        == '/mount-a-changed'
    assert CookieHeader(set_cookie_headers(headers_b2)[0]).get('path') \
        == '/mount-b'


def test_record_never_contains_the_cookie_value():
    server = Server(monitor_clients=False, cookie={
        'name': 'marker', 'path': '/scope'})
    with mock.patch.object(Socket, 'schedule_ping', lambda self: None):
        _, headers, body = wsgi_handshake(server)
    sid = handshake_sid(body)
    record = server.get_cookie_record(sid)
    assert sid not in str(record)
    assert all(str(value) != sid for value in record.values())
    written = set_cookie_headers(headers)[0]
    assert f'marker={sid}' in written  # the wire cookie still carries the sid
