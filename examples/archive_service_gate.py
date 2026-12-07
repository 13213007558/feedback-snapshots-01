#!/usr/bin/env python3
# examples/archive_service_gate.py
#
# End-to-end integration sample for the optional two-stage Curio Channel
# entry point:
#
#   1. Stage 1 - Channel connection authentication (curio.channel authkey
#      handshake).  BOTH internal client classes use the same fixed test
#      credential and both pass this segment.
#   2. Stage 2 - service purpose confirmation.  After authentication the
#      client sends a PurposeRequest; an async authorizer consults a license
#      / entitlement query.  Only the archive-worker class is licensed for
#      the "archive" purpose and reaches the archive service function.
#      The catalog-reader class is refused at this segment; a simulated
#      license-query outage produces a distinct "license_unavailable"
#      rejection (fail closed), followed by a recovery session.
#
# The demo records the exact Connection objects the archive service function
# receives and the final state of every connection (who closed it and why),
# writes a JSON ledger artifact and prints an on-call readable report.  The
# legacy call style ``Channel.accept(authkey=...)`` /
# ``Channel.connect(authkey=...)`` is exercised in a separate session and
# still works unchanged.
#
# Usage:
#     .venv/bin/python examples/archive_service_gate.py
#     .venv/bin/python examples/archive_service_gate.py --transport tcp
#     .venv/bin/python examples/archive_service_gate.py --transport pair
#
# ``auto`` (default) uses a real localhost TCP Channel and falls back to an
# in-process socketpair transport when the sandbox/host forbids bind().

from __future__ import annotations

import argparse
import json
import socket as stdlib_socket
import sys
from datetime import datetime, timezone
from pathlib import Path

import curio
from curio import Queue, spawn, sleep, TaskGroup
from curio.channel import (
    Channel,
    Connection,
    PurposeRequest,
    PurposeGrant,
    PurposeDenied,
    LicenseQueryUnavailable,
    ServicePurposeError,
    AccessLedger,
)
from curio.io import SocketStream, Socket as CurioSocket

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RECORD_PATH = REPO_ROOT / 'artifacts' / 'archive-channel-session-record.json'

# Fixed test-only credentials and identities.  These are deliberately
# constant so the acceptance scenario is reproducible; they are not secrets
# and must never be reused for a real deployment.
TEST_AUTHKEY = b'curio-channel-test-authkey-57410'

ARCHIVE_PURPOSE = 'archive'
ARCHIVE_CLIENT_KIND = 'archive-worker'
CATALOG_CLIENT_KIND = 'catalog-reader'

ARCHIVE_CLIENT_ID = 'archive-collector-test-01'
CATALOG_CLIENT_ID = 'catalog-reader-test-01'
OUTAGE_CLIENT_ID = 'archive-collector-test-02'
RECOVERY_CLIENT_ID = 'archive-collector-test-03'

# Fixed entitlement table for the test license query: exactly one client
# class is allowed to use the archive purpose.
TEST_ENTITLEMENTS = {
    ARCHIVE_CLIENT_KIND: {ARCHIVE_PURPOSE: True},
    CATALOG_CLIENT_KIND: {ARCHIVE_PURPOSE: False},
}

LEGACY_SERVER_MESSAGE = 'legacy-channel-hello'
LEGACY_CLIENT_MESSAGE = 'legacy-channel-ping'


class TestLicenseQuery:
    """
    Stand-in for the internal license/permission service.

    ``outage=True`` makes every query fail with
    :class:`LicenseQueryUnavailable` so the second check can be exercised
    against a temporarily unavailable dependency.
    """

    def __init__(self, entitlements):
        self.entitlements = {kind: dict(purposes)
                             for kind, purposes in entitlements.items()}
        self.outage = False
        self.queries = 0

    async def check(self, request):
        self.queries += 1
        if self.outage:
            raise LicenseQueryUnavailable(
                'test license query is temporarily unavailable (simulated)',
                purpose=request.purpose, client=request.client_id,
                client_kind=request.client_kind)
        allowed = self.entitlements.get(request.client_kind, {}).get(
            request.purpose, False)
        if not allowed:
            raise PurposeDenied(
                f'client kind {request.client_kind!r} has no license for '
                f'purpose {request.purpose!r}',
                purpose=request.purpose, client=request.client_id,
                client_kind=request.client_kind,
                reason='license entitlement missing')
        return PurposeGrant(True, 'fixed test entitlement allowed')


def build_archive_authorizer(license_query):
    """
    Build the optional ``purpose_authorizer`` for the archive gateway.

    The archive gateway only serves the ``archive`` purpose and then asks the
    license query whether the authenticated client class is entitled to it.
    """

    async def authorize(request):
        if request.purpose != ARCHIVE_PURPOSE:
            raise PurposeDenied(
                f'archive gateway only serves purpose {ARCHIVE_PURPOSE!r}, '
                f'received {request.purpose!r}',
                purpose=request.purpose, client=request.client_id,
                client_kind=request.client_kind,
                reason='unsupported service purpose')
        return await license_query.check(request)

    return authorize


async def archive_service(connection, archive_store):
    """
    The actual archive service function.  This is the only business entry
    point that receives Channel connections: the gate returns a connection
    only after both checks pass.  It stores one archive record and returns a
    receipt.
    """
    request_message = await connection.recv()
    record = request_message['record']
    archive_store.append(record)
    receipt = f'archive-receipt-{len(archive_store)}'
    await connection.send({'ok': True, 'receipt': receipt,
                           'stored': len(archive_store), 'record': record})
    return record


class PairListener:
    """
    Bind-free stand-in for a listening ``Channel.sock`` backed by
    ``socket.socketpair()``.  It implements just the async ``accept()``/
    ``close()`` surface :class:`Channel.accept` uses, which lets the full
    gated entry run inside a sandbox where ``bind()`` is blocked.
    """

    def __init__(self):
        self._queue = Queue()

    async def offer(self, raw_socket):
        await self._queue.put(CurioSocket(raw_socket))

    async def accept(self):
        client = await self._queue.get()
        return client, ('socketpair', 0)

    async def close(self):
        return None


class PairTransport:
    name = 'socketpair'

    def __init__(self):
        self.listener = PairListener()

    def new_server_channel(self):
        channel = Channel(('socketpair-local', 0))
        channel.sock = self.listener
        return channel

    async def connect(self, request=None, authkey=TEST_AUTHKEY):
        server_end, client_end = stdlib_socket.socketpair()
        await self.listener.offer(server_end)
        connection = Connection(SocketStream(client_end),
                               SocketStream(client_end))
        try:
            await connection.authenticate_client(authkey)
            if request is not None:
                await connection.request_service(request)
        except BaseException:
            await connection.close()
            raise
        return connection

    async def close(self):
        return None


class TcpTransport:
    name = 'tcp-localhost'

    def __init__(self, host='127.0.0.1'):
        self.host = host
        self._server_channel = None

    def new_server_channel(self):
        channel = Channel((self.host, 0))
        channel.bind()
        self._server_channel = channel
        return channel

    async def connect(self, request=None, authkey=TEST_AUTHKEY):
        client_channel = Channel(self._server_channel.address)
        return await client_channel.connect(authkey=authkey, request=request)

    async def close(self):
        if self._server_channel is not None:
            await self._server_channel.close()
            self._server_channel = None


def tcp_bind_available(host='127.0.0.1'):
    probe = stdlib_socket.socket(stdlib_socket.AF_INET,
                                 stdlib_socket.SOCK_STREAM)
    try:
        probe.bind((host, 0))
        probe.listen(1)
        return True
    except OSError:
        return False
    finally:
        probe.close()


def resolve_transport(kind):
    if kind == 'pair':
        return PairTransport()
    if kind == 'tcp':
        return TcpTransport()
    if tcp_bind_available():
        return TcpTransport()
    print('NOTE: local TCP bind is unavailable in this environment; '
          'using the bind-free socketpair transport.', file=sys.stderr)
    return PairTransport()


async def gated_server_loop(channel, ledger, authorizer, archive_store,
                            served_connections):
    """Server loop: the gated accept entry, then hand off to the service."""
    while True:
        connection = await channel.accept(
            authkey=TEST_AUTHKEY,
            purpose_authorizer=authorizer,
            audit=ledger)
        # This is the exact Connection object the archive service receives.
        served_connections.append(connection)
        try:
            await archive_service(connection, archive_store)
        finally:
            # The ledger wraps close() for delivered connections, so this
            # records the connection's terminal state as closed by service.
            await connection.close()


async def run_gated_client(transport, request, record_payload):
    """Run one client session; return (client_result, connection_or_None)."""
    result = {
        'client_id': request.client_id,
        'client_kind': request.client_kind,
        'purpose': request.purpose,
        'transport': transport.name,
        'authenticated': False,
        'admitted': False,
    }
    try:
        connection = await transport.connect(request=request)
    except ServicePurposeError as exc:
        # The Channel handshake (stage 1) completed before the purpose
        # exchange (stage 2) ran, so this client was authenticated.
        result['authenticated'] = True
        result.update(rejected_stage='purpose', outcome=exc.outcome,
                      reason=exc.reason or str(exc))
        return result, None
    except Exception as exc:  # transport/setup failure
        result.update(error=f'{type(exc).__name__}: {exc}')
        return result, None

    result['authenticated'] = True
    async with connection:
        await connection.send({'op': 'archive', 'record': record_payload})
        receipt = await connection.recv()
    result['admitted'] = True
    result['receipt'] = receipt
    return result, connection


async def legacy_server(channel, log):
    # The original calling convention: authkey only, no purpose gate/audit.
    connection = await channel.accept(authkey=TEST_AUTHKEY)
    async with connection:
        await connection.send(LEGACY_SERVER_MESSAGE)
        log['server_received'] = await connection.recv()


async def legacy_client(transport, log):
    connection = await transport.connect(request=None)
    async with connection:
        log['client_received'] = await connection.recv()
        await connection.send(LEGACY_CLIENT_MESSAGE)


async def run_legacy_session(transport_kind):
    transport = resolve_transport(transport_kind)
    channel = transport.new_server_channel()
    log = {}
    try:
        async with TaskGroup() as task_group:
            await task_group.spawn(legacy_server, channel, log)
            await task_group.spawn(legacy_client, transport, log)
    finally:
        await channel.close()
        await transport.close()
    return log


async def run_archive_demo(*, transport='auto', record_path=DEFAULT_RECORD_PATH):
    """
    Execute the full acceptance scenario and return the JSON-serializable
    record (the ledger itself is also returned for console reporting).
    """
    gate_transport = resolve_transport(transport)
    transport_kind = 'pair' if isinstance(gate_transport, PairTransport) else 'tcp'

    ledger = AccessLedger()
    license_query = TestLicenseQuery(TEST_ENTITLEMENTS)
    authorizer = build_archive_authorizer(license_query)
    archive_store = []
    served_connections = []

    channel = gate_transport.new_server_channel()
    server_task = await spawn(gated_server_loop, channel, ledger, authorizer,
                              archive_store, served_connections)
    await sleep(0.2)  # let the server park in accept()

    requests = [
        PurposeRequest(ARCHIVE_CLIENT_ID, ARCHIVE_PURPOSE, ARCHIVE_CLIENT_KIND,
                       'pair 1: licensed archive client'),
        PurposeRequest(CATALOG_CLIENT_ID, ARCHIVE_PURPOSE, CATALOG_CLIENT_KIND,
                       'pair 2: authenticated catalog client'),
        PurposeRequest(OUTAGE_CLIENT_ID, ARCHIVE_PURPOSE, ARCHIVE_CLIENT_KIND,
                       'outage: license query temporarily unavailable'),
        PurposeRequest(RECOVERY_CLIENT_ID, ARCHIVE_PURPOSE, ARCHIVE_CLIENT_KIND,
                       'recovery after license query restored'),
    ]
    payloads = ['archive-record-001', None, None, 'archive-record-002']

    client_results = []
    first, _ = await run_gated_client(gate_transport, requests[0], payloads[0])
    client_results.append(first)
    second, _ = await run_gated_client(gate_transport, requests[1], payloads[1])
    client_results.append(second)

    # Simulate the license dependency going down for one session, then back.
    license_query.outage = True
    third, _ = await run_gated_client(gate_transport, requests[2], payloads[2])
    client_results.append(third)
    license_query.outage = False
    fourth, _ = await run_gated_client(gate_transport, requests[3], payloads[3])
    client_results.append(fourth)

    await sleep(0.2)
    await server_task.cancel()
    await sleep(0.1)
    await channel.close()
    await gate_transport.close()

    legacy_log = await run_legacy_session(transport_kind)

    gate_records = ledger.records
    delivered_records = [record for record in gate_records
                         if record.delivered_to_service]
    rejection_records = [record for record in gate_records
                         if not record.delivered_to_service]

    checks = {
        'all_four_sessions_passed_authentication': all(
            record.client_id for record in gate_records),
        'archive_pair_allowed_and_served': (
            client_results[0]['admitted']
            and client_results[0]['receipt']['stored'] == 1),
        'catalog_pair_rejected_at_purpose_segment': (
            client_results[1].get('outcome') == 'purpose_denied'),
        'license_outage_reported_distinctly': (
            client_results[2].get('outcome') == 'license_unavailable'),
        'archive_retry_after_recovery_allowed': client_results[3]['admitted'],
        'service_function_received_exactly_two_connections': (
            len(served_connections) == 2
            and len(ledger.served_connections()) == 2),
        'served_connections_match_ledger_objects': all(
            actual is record.connection
            for actual, record in zip(served_connections, delivered_records)),
        'every_connection_has_final_state': all(
            record.final_state for record in gate_records),
        'delivered_connections_closed_by_service': [
            record.final_state for record in delivered_records
        ] == ['closed_by_service', 'closed_by_service'],
        'rejected_connections_closed_by_gate': [
            record.closed_by for record in rejection_records
        ] == ['channel_gate', 'channel_gate'],
        'rejection_outcomes_are_distinct_segments': [
            record.outcome for record in rejection_records
        ] == ['purpose_denied', 'license_unavailable'],
        'archive_store_received_only_allowed_records': (
            archive_store == ['archive-record-001', 'archive-record-002']),
        'license_query_was_used_for_every_purpose': (
            license_query.queries == 4),
        'legacy_call_style_still_works': (
            legacy_log == {'server_received': LEGACY_CLIENT_MESSAGE,
                           'client_received': LEGACY_SERVER_MESSAGE}),
    }
    all_passed = all(checks.values())

    record = {
        'scenario': 'curio-channel-archive-service-purpose-gate',
        'question_id': 'FB-20261208-WORK-57410',
        'generated_at_utc': datetime.now(timezone.utc).isoformat(),
        'transport': gate_transport.name,
        'test_credentials': {
            'authkey': TEST_AUTHKEY.decode('ascii'),
            'note': 'fixed test-only shared Channel authkey; test values only',
        },
        'client_classes': [
            {'client_id': ARCHIVE_CLIENT_ID, 'client_kind': ARCHIVE_CLIENT_KIND,
             'expected': 'authenticated and licensed for archive'},
            {'client_id': CATALOG_CLIENT_ID, 'client_kind': CATALOG_CLIENT_KIND,
             'expected': 'authenticated but refused at purpose/license check'},
        ],
        'license_service': {
            'entitlements': TEST_ENTITLEMENTS,
            'outage_simulated_during_session_3': True,
            'queries': license_query.queries,
        },
        'client_results': client_results,
        'gate_summary': ledger.summary(),
        'gate_records': ledger.snapshot(),
        'service_received_connections': [
            {'connection_id': record.connection_id,
             'client_id': record.client_id,
             'client_kind': record.client_kind,
             'purpose': record.purpose, 'peer': record.peer,
             'final_state': record.final_state,
             'closed_by': record.closed_by}
            for record in delivered_records],
        'archive_store': archive_store,
        'legacy_compatibility': {
            'entry': 'Channel.accept(authkey=...) and Channel.connect(authkey=...)',
            'exchange': legacy_log,
            'ok': checks['legacy_call_style_still_works'],
        },
        'checks': checks,
        'all_checks_passed': all_passed,
    }

    if record_path:
        path = Path(record_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(record, ensure_ascii=False, indent=2) + '\n',
                        encoding='utf-8')
        record['record_path'] = str(path)
        report_path = path.with_suffix('.report.txt')
        report_lines = [ledger.report(), '', 'Client results:']
        for result in client_results:
            report_lines.append('  - ' + json.dumps(
                result, ensure_ascii=False, sort_keys=True))
        report_lines.extend(['', 'Checks:'])
        report_lines.extend(
            f'  [{"PASS" if passed else "FAIL"}] {name}'
            for name, passed in checks.items())
        report_path.write_text('\n'.join(report_lines) + '\n',
                               encoding='utf-8')
        record['report_path'] = str(report_path)

    return record, ledger


def main(argv=None):
    parser = argparse.ArgumentParser(
        description='Curio Channel two-stage authentication + archive purpose gate demo')
    parser.add_argument('--transport', choices=['auto', 'tcp', 'pair'],
                        default='auto',
                        help='session transport (default: auto, TCP with pair fallback)')
    parser.add_argument('--record-path', default=str(DEFAULT_RECORD_PATH),
                        help='JSON ledger output path')
    parser.add_argument('--no-record', action='store_true',
                        help='do not write the JSON ledger artifact')
    args = parser.parse_args(argv)

    record, ledger = curio.run(run_archive_demo(
        transport=args.transport,
        record_path=None if args.no_record else args.record_path))

    print(ledger.report())
    print()
    print('Client results:')
    for result in record['client_results']:
        print('  -', json.dumps(result, ensure_ascii=False, sort_keys=True))
    print()
    print('Checks:')
    for name, passed in record['checks'].items():
        print(f'  [{"PASS" if passed else "FAIL"}] {name}')
    if record.get('record_path'):
        print(f'\nJSON record written to: {record["record_path"]}')
    if record.get('report_path'):
        print(f'On-call report written to: {record["report_path"]}')

    if not record['all_checks_passed']:
        print('\nARCHIVE GATE DEMO: ONE OR MORE CHECKS FAILED', file=sys.stderr)
        return 1
    print('\nARCHIVE GATE DEMO: ALL CHECKS PASSED')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
