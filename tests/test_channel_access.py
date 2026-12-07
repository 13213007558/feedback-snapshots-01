# test_channel_access.py
#
# Acceptance tests for the optional two-stage Curio Channel entry point:
#   stage 1 - Channel authentication (both internal client classes pass)
#   stage 2 - service purpose / license confirmation (only the archive class
#             is allowed; license-query outage is a distinct rejection)
#
# The end-to-end scenario is the delivered example
# ``examples/archive_service_gate.py`` and is exercised over a bind-free
# socketpair transport (the real ``Channel.accept`` gated entry with an
# injected listener) plus a real localhost TCP transport when bind is
# available.  Low-level protocol and ledger behaviour is tested directly
# with socketpair Connection pairs.

import importlib.util
import inspect
import json
import socket as stdlib_socket
from pathlib import Path

import pytest

from curio import TaskGroup
from curio.channel import (
    Channel,
    Connection,
    AuthenticationError,
    PurposeRequest,
    PurposeGrant,
    PurposeDenied,
    LicenseQueryUnavailable,
    PurposeProtocolError,
    ServicePurposeError,
    AccessLedger,
    PURPOSE_DENIED,
    STAGE_AUTHENTICATION,
    STAGE_PURPOSE,
    OUTCOME_PURPOSE_DENIED,
    OUTCOME_LICENSE_UNAVAILABLE,
    CLOSED_BY_GATE,
)
from curio.io import SocketStream

TEST_AUTHKEY = b'curio-channel-test-authkey-57410'

EXAMPLE_PATH = (Path(__file__).resolve().parent.parent
                / 'examples' / 'archive_service_gate.py')


def _load_example():
    spec = importlib.util.spec_from_file_location(
        'archive_service_gate_example', EXAMPLE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


archive_demo = _load_example()


@pytest.fixture
def conn_pair():
    sock1, sock2 = stdlib_socket.socketpair()
    c1 = Connection(SocketStream(sock1), SocketStream(sock1))
    c2 = Connection(SocketStream(sock2), SocketStream(sock2))
    return c1, c2


def _bind_available():
    probe = stdlib_socket.socket(stdlib_socket.AF_INET,
                                 stdlib_socket.SOCK_STREAM)
    try:
        probe.bind(('127.0.0.1', 0))
        probe.listen(1)
        return True
    except OSError:
        return False
    finally:
        probe.close()


TCP_BIND_AVAILABLE = _bind_available()
requires_tcp_bind = pytest.mark.skipif(
    not TCP_BIND_AVAILABLE,
    reason='local socket bind is blocked in this environment')


# ---------------------------------------------------------------------------
# Contract / backward compatibility
# ---------------------------------------------------------------------------

def test_accept_connect_signatures_remain_backward_compatible():
    accept_params = inspect.signature(Channel.accept).parameters
    connect_params = inspect.signature(Channel.connect).parameters
    assert accept_params['authkey'].default is None
    assert connect_params['authkey'].default is None
    # New optional entry parameters, all defaulted so old calls are unchanged.
    assert accept_params['purpose_authorizer'].default is None
    assert accept_params['audit'].default is None
    assert connect_params['purpose'].default is None
    assert connect_params['request'].default is None


def test_exception_stages_are_distinct():
    assert AuthenticationError.stage == STAGE_AUTHENTICATION
    assert PurposeDenied.stage == STAGE_PURPOSE
    assert LicenseQueryUnavailable.stage == STAGE_PURPOSE
    assert PurposeDenied.outcome == OUTCOME_PURPOSE_DENIED
    assert LicenseQueryUnavailable.outcome == OUTCOME_LICENSE_UNAVAILABLE
    assert issubclass(PurposeDenied, ServicePurposeError)
    assert issubclass(LicenseQueryUnavailable, ServicePurposeError)
    assert not issubclass(PurposeDenied, AuthenticationError)


# ---------------------------------------------------------------------------
# Stage-2 protocol over socketpair Connection pairs
# ---------------------------------------------------------------------------

def test_purpose_grant_after_auth(kernel, conn_pair):
    server_conn, client_conn = conn_pair
    request = PurposeRequest('archive-01', 'archive', 'archive-worker')
    seen = {}

    async def authorize(req):
        seen['request'] = req
        return PurposeGrant(True, 'ok')

    async def server():
        await server_conn.authenticate_server(TEST_AUTHKEY)
        req, decision = await server_conn.review_purpose(authorize)
        assert req is request
        assert decision.allowed is True
        await server_conn.send('served')
        await server_conn.close()

    async def client():
        await client_conn.authenticate_client(TEST_AUTHKEY)
        returned = await client_conn.request_service(request)
        assert returned == request
        assert await client_conn.recv() == 'served'
        await client_conn.close()

    async def main():
        async with TaskGroup() as group:
            await group.spawn(server)
            await group.spawn(client)

    kernel.run(main())
    assert seen['request'].client_id == 'archive-01'


def test_purpose_denied_verdict_and_fields(kernel, conn_pair):
    server_conn, client_conn = conn_pair
    request = PurposeRequest('catalog-01', 'archive', 'catalog-reader')

    async def deny(req):
        raise PurposeDenied('no license', purpose=req.purpose,
                            client=req.client_id, client_kind=req.client_kind,
                            reason='entitlement missing')

    async def server():
        await server_conn.authenticate_server(TEST_AUTHKEY)
        with pytest.raises(PurposeDenied) as excinfo:
            await server_conn.review_purpose(deny)
        assert excinfo.value.outcome == 'purpose_denied'
        assert excinfo.value.client_kind == 'catalog-reader'
        await server_conn.close()

    async def client():
        await client_conn.authenticate_client(TEST_AUTHKEY)
        with pytest.raises(PurposeDenied) as excinfo:
            await client_conn.request_service(request)
        assert excinfo.value.outcome == 'purpose_denied'
        assert excinfo.value.purpose == 'archive'
        assert excinfo.value.client == 'catalog-01'
        assert excinfo.value.client_kind == 'catalog-reader'
        assert 'entitlement missing' in excinfo.value.reason
        await client_conn.close()

    async def main():
        async with TaskGroup() as group:
            await group.spawn(server)
            await group.spawn(client)

    kernel.run(main())


def test_license_unavailable_is_distinct_outcome(kernel, conn_pair):
    server_conn, client_conn = conn_pair
    request = PurposeRequest('archive-02', 'archive', 'archive-worker')

    async def outage(req):
        raise LicenseQueryUnavailable('license backend down')

    async def server():
        await server_conn.authenticate_server(TEST_AUTHKEY)
        with pytest.raises(LicenseQueryUnavailable) as excinfo:
            await server_conn.review_purpose(outage)
        assert excinfo.value.outcome == 'license_unavailable'
        await server_conn.close()

    async def client():
        await client_conn.authenticate_client(TEST_AUTHKEY)
        with pytest.raises(LicenseQueryUnavailable) as excinfo:
            await client_conn.request_service(request)
        assert isinstance(excinfo.value, ServicePurposeError)
        assert not isinstance(excinfo.value, PurposeDenied)
        await client_conn.close()

    async def main():
        async with TaskGroup() as group:
            await group.spawn(server)
            await group.spawn(client)

    kernel.run(main())


def test_false_authorizer_decision_is_denial(kernel, conn_pair):
    server_conn, client_conn = conn_pair
    request = PurposeRequest('x', 'archive', 'catalog-reader')

    async def authorize(req):
        return False

    async def server():
        await server_conn.authenticate_server(TEST_AUTHKEY)
        with pytest.raises(PurposeDenied):
            await server_conn.review_purpose(authorize)
        await server_conn.close()

    async def client():
        await client_conn.authenticate_client(TEST_AUTHKEY)
        with pytest.raises(PurposeDenied):
            await client_conn.request_service(request)
        await client_conn.close()

    async def main():
        async with TaskGroup() as group:
            await group.spawn(server)
            await group.spawn(client)

    kernel.run(main())


def test_bad_purpose_marker_is_protocol_error(kernel, conn_pair):
    server_conn, client_conn = conn_pair

    async def authorize(_request):
        return True

    async def server():
        await server_conn.authenticate_server(TEST_AUTHKEY)
        # Client sends a non-purpose message; review_purpose must classify it.
        with pytest.raises(PurposeProtocolError):
            await server_conn.review_purpose(authorize)
        await server_conn.close()

    async def client():
        await client_conn.authenticate_client(TEST_AUTHKEY)
        await client_conn.send_bytes(b'not-a-purpose-message')
        # Server replies with a denial verdict for the bad marker.
        reply = await client_conn.recv_bytes(maxlength=256)
        assert reply.startswith(PURPOSE_DENIED)
        await client_conn.close()

    async def main():
        async with TaskGroup() as group:
            await group.spawn(server)
            await group.spawn(client)

    kernel.run(main())


# ---------------------------------------------------------------------------
# Ledger / observability
# ---------------------------------------------------------------------------

def test_ledger_records_rejections_delivery_and_final_state(kernel):
    ledger = AccessLedger()
    rejected = ledger.begin(('127.0.0.1', 1234))
    ledger.record_rejection(
        rejected, stage=STAGE_PURPOSE, outcome=OUTCOME_PURPOSE_DENIED,
        reason='no license', client_id='catalog-1', purpose='archive',
        client_kind='catalog-reader', closed_by=CLOSED_BY_GATE)
    ledger.mark_closed(rejected, closed_by=CLOSED_BY_GATE,
                       final_state=OUTCOME_PURPOSE_DENIED)

    delivered = ledger.begin(('127.0.0.1', 1235))

    class FakeConnection:
        def __init__(self):
            self.closed = False

        async def close(self):
            self.closed = True

    conn = FakeConnection()
    request = PurposeRequest('archive-1', 'archive', 'archive-worker')
    ledger.mark_delivered(delivered, conn, request)
    ledger.track_close(conn, delivered)

    async def close_it():
        await conn.close()

    kernel.run(close_it())

    snapshot = ledger.snapshot()
    # JSON serializable and connection object excluded from the dict.
    json.dumps(snapshot, ensure_ascii=False)
    assert snapshot[0]['final_state'] == 'purpose_denied'
    assert snapshot[0]['closed_by'] == 'channel_gate'
    assert snapshot[0]['delivered_to_service'] is False
    assert snapshot[1]['client_kind'] == 'archive-worker'
    assert snapshot[1]['connection_repr'].startswith('<')
    assert ledger.served_connections() == [conn]
    assert delivered.final_state == 'closed_by_service'
    assert conn.closed is True
    assert ledger.summary() == {
        'attempts': 2, 'delivered_to_service': 1,
        'outcomes': {'purpose_denied': 1, 'purpose_granted': 1}}
    assert len(ledger.rejected('purpose_denied')) == 1


# ---------------------------------------------------------------------------
# Full acceptance scenario (delivered example) over pair + TCP transports
# ---------------------------------------------------------------------------

def test_archive_demo_pair_transport(kernel):
    record, ledger = kernel.run(
        archive_demo.run_archive_demo(transport='pair', record_path=None))

    assert record['all_checks_passed'] is True
    assert record['transport'] == 'socketpair'
    checks = record['checks']
    assert checks['all_four_sessions_passed_authentication']
    assert checks['archive_pair_allowed_and_served']
    assert checks['catalog_pair_rejected_at_purpose_segment']
    assert checks['license_outage_reported_distinctly']
    assert checks['archive_retry_after_recovery_allowed']
    assert checks['service_function_received_exactly_two_connections']
    assert checks['served_connections_match_ledger_objects']
    assert checks['every_connection_has_final_state']
    assert checks['delivered_connections_closed_by_service']
    assert checks['rejected_connections_closed_by_gate']
    assert checks['rejection_outcomes_are_distinct_segments']
    assert checks['archive_store_received_only_allowed_records']
    assert checks['legacy_call_style_still_works']

    outcomes = [result.get('outcome') or ('granted' if result['admitted'] else 'error')
                for result in record['client_results']]
    assert outcomes == ['granted', 'purpose_denied', 'license_unavailable', 'granted']
    assert [item['client_kind'] for item in record['service_received_connections']] == [
        'archive-worker', 'archive-worker']
    assert record['legacy_compatibility']['ok'] is True
    # The ledger report names both segments and the closing responsibility.
    report = ledger.report()
    assert 'stage=authentication' in report or 'stage=service' in report
    assert 'purpose_denied' in report and 'license_unavailable' in report
    assert 'closed_by=channel_gate' in report
    assert 'final_state=closed_by_service' in report
    # Record is JSON-serializable.
    json.dumps(record, ensure_ascii=False)


@requires_tcp_bind
def test_archive_demo_tcp_transport(kernel):
    record, _ledger = kernel.run(
        archive_demo.run_archive_demo(transport='tcp', record_path=None))
    assert record['all_checks_passed'] is True
    assert record['transport'] == 'tcp-localhost'
    assert record['checks']['legacy_call_style_still_works']
    outcomes = [result.get('outcome') or ('granted' if result['admitted'] else 'error')
                for result in record['client_results']]
    assert outcomes == ['granted', 'purpose_denied', 'license_unavailable', 'granted']


def test_example_script_help():
    # The CLI entry point must be importable and expose the transport flag.
    assert callable(archive_demo.main)
    parser_args = ['--help']
    with pytest.raises(SystemExit) as excinfo:
        archive_demo.main(parser_args)
    assert excinfo.value.code == 0
