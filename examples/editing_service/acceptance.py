#!/usr/bin/env python3
"""Local acceptance check for namespace-session end/reclamation semantics.

This is the reproducible evidence script for the editing-service scenario:

* one python-socketio ``Server`` (threading mode) hosts ``/edit``
  (short-lived editing profiles) and ``/draft`` (approved recovery drafts
  with an independent retention window) on one Engine.IO connection;
* the ``/edit`` update's deferred callback is held on a gate while the old
  connection is destroyed and a new connection is established;
* the real Engine.IO session dictionaries are inspected
  (``server.eio.sockets[*].session``);
* the ``/draft`` namespace is read and written on the new connection;
* after the old callback resumes it must be fenced and the ended/expired
  editing profile must not reappear.

Modes:

* ``python examples/editing_service/acceptance.py`` (default) starts a real
  loopback WSGI/WebSocket server and drives it with a raw Socket.IO client.
  If local port binding is denied by the sandbox it automatically falls back
  to the in-process packet driver, which exercises the same server dispatch
  and the same real Engine.IO session objects without a TCP listener.
* ``--inprocess`` forces the in-process driver.

Exit code is ``0`` only when every invariant holds.
"""

from __future__ import annotations

import argparse
import sys
import traceback
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from socketio.editing_service import CallbackGate  # noqa: E402

from tests.test_session_lifecycle import (  # noqa: E402
    InProcessLink,
    LoopbackSocketServer,
    SocketLink,
    assert_full_reconnect_race,
    assert_same_transport_namespace_reconnect,
    build_service,
)


def _close(link):
    if link is None:
        return
    try:
        link.close()
    except Exception:
        pass


def _print_ledger(title, report=None, service=None):
    print('\n=== %s ===' % title)
    if report is not None:
        print('old Engine.IO sid : %s (generation %s)'
              % (report['old_eio_sid'], report['old_generation']))
        print('new Engine.IO sid : %s (generation %s)'
              % (report['new_eio_sid'], report['new_generation']))
        print('ordered event ledger:')
        for index, event in enumerate(report['ledger']):
            print('  %2d. %s' % (index + 1, event))
        print('actual Engine.IO session data after old callback resume:')
        for eio_sid, session in report['engineio_sessions'].items():
            print('  eio_sid=%s' % eio_sid)
            for namespace, data in session.items():
                print('    %s -> %r' % (namespace, data))
    if service is not None:
        print('contained callback exceptions:')
        for error in service.callback_errors:
            print('  - %s generation=%s reason=%s'
                  % (error['type'], error['generation'],
                     getattr(error['error'], 'reason', error.get('message'))))


def run_headline(transport):
    gate = CallbackGate()
    server, service = build_service(gate=gate)
    httpd = None
    old_link = None
    new_link = None
    effective = transport
    try:
        if transport == 'socket':
            httpd = LoopbackSocketServer(server)
            try:
                httpd.start()
            except OSError as exc:
                print('[acceptance] loopback bind unavailable (%r); '
                      'using in-process packet driver' % exc)
                effective = 'inprocess'
                httpd = None
        if effective == 'socket':
            old_link = SocketLink(httpd.url)

            def new_factory():
                return SocketLink(httpd.url)
        else:
            old_link = InProcessLink(server)

            def new_factory():
                return InProcessLink(server)
        report, new_link = assert_full_reconnect_race(
            server, service, old_link, new_factory, gate)
        _print_ledger(
            'HEADLINE: old callback pending across full reconnect '
            '(transport=%s)' % effective, report=report, service=service)
        print('[acceptance] HEADLINE PASS: ended /edit profile did not '
              'resurrect; /draft stayed readable and writable')
        return True
    except Exception:
        print('[acceptance] HEADLINE FAIL:')
        traceback.print_exc()
        return False
    finally:
        _close(old_link)
        _close(new_link)
        if httpd is not None:
            httpd.stop()
        else:
            try:
                server.shutdown()
            except Exception:
                pass


def run_same_transport(transport):
    gate = CallbackGate()
    server, service = build_service(gate=gate)
    httpd = None
    link = None
    effective = transport
    try:
        if transport == 'socket':
            httpd = LoopbackSocketServer(server)
            try:
                httpd.start()
            except OSError as exc:
                print('[acceptance] loopback bind unavailable (%r); '
                      'using in-process packet driver' % exc)
                effective = 'inprocess'
                httpd = None
        link = SocketLink(httpd.url) if effective == 'socket' \
            else InProcessLink(server)
        assert_same_transport_namespace_reconnect(server, service, link, gate)
        _print_ledger(
            'SAME-TRANSPORT: /edit namespace reconnected on the shared '
            'Engine.IO connection (transport=%s)' % effective,
            service=service)
        print('[acceptance] SAME-TRANSPORT PASS: namespace session data was '
              'reclaimed and the stale callback was fenced')
        return True
    except Exception:
        print('[acceptance] SAME-TRANSPORT FAIL:')
        traceback.print_exc()
        return False
    finally:
        _close(link)
        if httpd is not None:
            httpd.stop()
        else:
            try:
                server.shutdown()
            except Exception:
                pass


def main(argv=None):
    parser = argparse.ArgumentParser(
        description='Namespace session reclamation acceptance check')
    parser.add_argument('--inprocess', action='store_true',
                        help='use the in-process packet driver instead of a '
                             'real loopback socket server')
    parser.add_argument('--only', choices=['headline', 'same-transport'],
                        default=None)
    args = parser.parse_args(argv)
    transport = 'inprocess' if args.inprocess else 'socket'

    results = []
    if args.only in (None, 'headline'):
        results.append(('headline', run_headline(transport)))
    if args.only in (None, 'same-transport'):
        results.append(('same-transport', run_same_transport(transport)))

    print('\n=== SUMMARY ===')
    for name, ok in results:
        print('  %-16s %s' % (name.upper(), 'PASS' if ok else 'FAIL'))
    return 0 if all(ok for _, ok in results) else 1


if __name__ == '__main__':
    raise SystemExit(main())
