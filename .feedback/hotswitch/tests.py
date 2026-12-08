"""Deterministic, network-free tests for the parser hot-switch machinery.

Run from the ``.feedback`` directory::

    python -m hotswitch.tests

Everything runs over socketpair-backed fake servers, so no TCP port, server
process or extra service is required. The tests assert the safety invariants the
cutover depends on, independently of the end-to-end demo's timing.
"""

from __future__ import annotations

from redis._parsers import _HiredisParser, _RESP3Parser

from .coordinator import ParserHotSwitch, _unwrap, backend_for
from .evidence import ReceiptLedger, SwitchError, rss_mib
from .fakeredis import FakeRedisServer
from .lab import BusinessIdGenerator, build_pool, digest_reply


def test_in_use_guard_defers_switch_to_reply_boundary() -> None:
    server = FakeRedisServer(large_size=64 * 1024)
    pool = build_pool([server], parser_class=_RESP3Parser, protocol=3,
                      large_size=64 * 1024)
    coord = ParserHotSwitch(pool)
    coord.instrument()
    coord._target_backend = "hiredis"

    conn = pool.get_connection()
    physical = _unwrap(conn)
    fd = physical._sock.fileno()
    assert coord._switch_connection(physical) is None
    assert fd in coord.guard_refusals
    assert backend_for(physical._get_parser()) == "python"

    pool.release(conn)
    idle = _unwrap(pool._available_connections[0])
    event = coord._switch_connection(idle)
    assert event is not None
    assert event.old_backend == "python"
    assert event.new_backend == "hiredis"
    assert event.socket_fd == fd
    assert isinstance(idle._get_parser(), _HiredisParser)
    coord.restore_hooks()
    server.stop()


def test_switch_preserves_socket_and_matches_results() -> None:
    server = FakeRedisServer(large_size=256 * 1024, nested_depth=4, nested_fan=3)
    pool = build_pool([server], parser_class=_RESP3Parser, protocol=3,
                      large_size=256 * 1024)
    from redis import Redis

    client = Redis(connection_pool=pool)
    coord = ParserHotSwitch(pool)
    coord.instrument()

    fd_before = _unwrap(pool._available_connections[0])._sock.fileno()
    large_py = client.get("large")
    nested_py = client.get("nested")

    coord.cutover("hiredis")
    assert _unwrap(pool._available_connections[0])._sock.fileno() == fd_before
    assert client.get("large") == large_py
    assert client.get("nested") == nested_py

    coord.cutover("python")
    assert _unwrap(pool._available_connections[0])._sock.fileno() == fd_before
    assert client.get("large") == large_py
    assert digest_reply(client.get("nested")) == digest_reply(nested_py)
    coord.restore_hooks()
    server.stop()


def test_socket_bytes_attributed_to_both_backends() -> None:
    server = FakeRedisServer(large_size=128 * 1024)
    pool = build_pool([server], parser_class=_RESP3Parser, protocol=3,
                      large_size=128 * 1024)
    from redis import Redis

    client = Redis(connection_pool=pool)
    coord = ParserHotSwitch(pool)
    coord.instrument()
    client.get("large")
    coord.cutover("hiredis")
    client.get("large")
    coord.cutover("python")

    snapshot = coord.byte_counter.snapshot()
    assert len(snapshot) == 1
    bucket = next(iter(snapshot.values()))
    assert bucket["python"] > 0
    assert bucket["hiredis"] > 0
    assert bucket["total"] == bucket["python"] + bucket["hiredis"]
    coord.restore_hooks()
    server.stop()


def test_receipt_ledger_rejects_duplicate_business_ids() -> None:
    ledger = ReceiptLedger()
    gen = BusinessIdGenerator()
    ids = [gen.next() for _ in range(3)]
    for business_id in ids:
        ledger.append(business_id, "python", 3, 0, 0.1)
    try:
        ledger.append(ids[0], "hiredis", 3, 0, 0.1)
    except SwitchError:
        pass
    else:
        raise AssertionError("duplicate business id must raise")
    counts = ledger.count_by_backend()
    assert counts["python"] == 3


def test_rss_measurement_is_current_and_positive() -> None:
    baseline = rss_mib()
    assert baseline > 1.0
    blob = bytearray(8 * 1024 * 1024)
    for i in range(0, len(blob), 4096):
        blob[i] = 1
    assert rss_mib() >= baseline + 7.0
    del blob


def test_buffer_drain_guard_blocks_swap_with_unread_bytes() -> None:
    from .coordinator import _parser_buffer_drained

    server = FakeRedisServer(large_size=64 * 1024)
    pool = build_pool([server], parser_class=_RESP3Parser, protocol=3,
                      large_size=64 * 1024)
    physical = _unwrap(pool._available_connections[0])
    parser = physical._get_parser()
    assert _parser_buffer_drained(parser) is True
    # Feed the hiredis reader partial bytes and confirm the drain check sees it.
    coord = ParserHotSwitch(pool)
    coord._target_backend = "hiredis"
    physical.set_parser(_HiredisParser)
    new_parser = physical._get_parser()
    new_parser.on_connect(physical)
    new_parser._reader.feed(b"$5\r\nhe")  # incomplete bulk frame
    assert _parser_buffer_drained(new_parser) is False
    server.stop()


ALL = [
    test_in_use_guard_defers_switch_to_reply_boundary,
    test_switch_preserves_socket_and_matches_results,
    test_socket_bytes_attributed_to_both_backends,
    test_receipt_ledger_rejects_duplicate_business_ids,
    test_rss_measurement_is_current_and_positive,
    test_buffer_drain_guard_blocks_swap_with_unread_bytes,
]


def main() -> int:
    for test in ALL:
        test()
        print(f"PASS {test.__name__}")
    print(f"\n{len(ALL)} hot-switch tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
