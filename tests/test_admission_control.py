"""Tests for the runtime-tunable HTTP admission gate.

The gate is the mechanism behind the 48 -> 12 -> 48 intake change: it counts
admitted HTTP request cycles only (never idle keep-alive connections or
upgraded WebSockets), evaluates the current limit on every request, and never
revokes cycles already admitted.
"""

from __future__ import annotations

import asyncio
import http.client
import json
import os
import threading
import time
import warnings
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from uvicorn.server import AdmissionGate, Server, parse_admission_limit

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")


def test_gate_starts_disabled_and_counts_all_cycles() -> None:
    gate = AdmissionGate()
    assert gate.limit is None
    assert gate.acquire() is True
    assert gate.acquire() is True
    assert gate.active_requests == 2
    gate.release()
    gate.release()
    assert gate.active_requests == 0


def test_gate_enforces_live_cap_without_queuing() -> None:
    gate = AdmissionGate(limit=2)
    assert gate.acquire() is True
    assert gate.acquire() is True
    assert gate.acquire() is False
    assert gate.active_requests == 2
    assert gate.total_rejected == 1

    gate.release()
    assert gate.acquire() is True
    assert gate.active_requests == 2
    gate.release()
    gate.release()
    gate.release()
    assert gate.active_requests == 0


def test_lowering_limit_grandfathers_in_flight_and_tightens_new_admissions() -> None:
    gate = AdmissionGate(limit=48)
    for _ in range(48):
        assert gate.acquire() is True

    event = gate.set_limit(12, source="control-file")
    assert event is not None and event["previous"] == 48 and event["limit"] == 12
    # The 48 already-admitted cycles keep running; no new slot is granted
    # while the gauge is above the new cap.
    assert gate.acquire() is False
    for _ in range(37):
        gate.release()
    # Gauge is now 11: one slot under the reduced cap of 12, so one more
    # cycle is admitted and the gate is full again.
    assert gate.acquire() is True
    assert gate.acquire() is False

    gate.set_limit(48, source="control-file")
    assert gate.limit == 48
    assert gate.acquire() is True
    for _ in range(13):
        gate.release()


def test_set_limit_is_idempotent_and_records_changes() -> None:
    gate = AdmissionGate(limit=48)
    assert gate.set_limit(48) is None
    assert len(gate.change_history) == 0
    assert gate.set_limit(12) is not None
    assert gate.set_limit(12) is None
    assert len(gate.change_history) == 1


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("48\n", 48),
        (" 12 ", 12),
        ("0", 0),
        ("off", None),
        ("NONE", None),
        ("disabled", None),
        ("-", None),
        (b"12\n", 12),
    ],
)
def test_parse_admission_limit(raw: str | bytes, expected: int | None) -> None:
    assert parse_admission_limit(raw) == expected


@pytest.mark.parametrize("raw", ["", "abc", "-3", "1.5", "12x"])
def test_parse_admission_limit_rejects_bad_values(raw: str) -> None:
    with pytest.raises(ValueError):
        parse_admission_limit(raw)


async def _admission_app(scope, receive, send):  # type: ignore[no-untyped-def]
    if scope["type"] != "http":
        return
    path = scope["path"]
    query = scope.get("query_string", b"").decode()
    if path == "/slow":
        delay = 0.4
        for part in query.split("&"):
            if part.startswith("d="):
                delay = float(part[2:])
        await asyncio.sleep(delay)
        body = json.dumps({"ok": True, "path": path}).encode()
    else:
        body = b'{"ok":true}'
    await send(
        {
            "type": "http.response.start",
            "status": 200,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


def _get(host: str, port: int, path: str, conn: http.client.HTTPConnection | None = None):
    own = conn is None
    connection = conn or http.client.HTTPConnection(host, port, timeout=10)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        payload = response.read()
        return response.status, response.getheader("Connection"), payload
    finally:
        if own:
            connection.close()


def test_control_file_changes_limit_live_and_keepalive_is_rejudged(tmp_path: Path) -> None:
    control_file = tmp_path / "admission.limit"
    status_file = tmp_path / "status.jsonl"
    control_file.write_text("2\n", encoding="utf-8")

    async def scenario() -> None:
        from uvicorn.config import Config

        config = Config(
            _admission_app,
            host="127.0.0.1",
            port=0,
            http="h11",
            ws="websockets",
            log_level="error",
            access_log=False,
            admission_limit=2,
            admission_control_file=str(control_file),
            admission_status_file=str(status_file),
        )
        server = Server(config)
        serve_task = asyncio.create_task(server.serve())
        try:
            deadline = time.monotonic() + 15
            while not server.started and time.monotonic() < deadline:
                await asyncio.sleep(0.05)
            assert server.started
            port = server.servers[0].sockets[0].getsockname()[1]  # type: ignore[attr-defined]
            gate = server.server_state.admission

            deadline = time.monotonic() + 5
            while gate.limit != 2 and time.monotonic() < deadline:
                await asyncio.sleep(0.05)
            assert gate.limit == 2

            # Three simultaneous slow requests against a cap of two: exactly
            # two are admitted and one gets an immediate 503. The blocking
            # HTTP clients run in worker threads and are awaited via
            # wrap_future so this in-process server's event loop stays live.
            with ThreadPoolExecutor(max_workers=3) as pool:
                futures = [pool.submit(_get, "127.0.0.1", port, "/slow?d=0.4") for _ in range(3)]
                outcomes = await asyncio.gather(*(asyncio.wrap_future(future) for future in futures))
            statuses = sorted(status for status, _, _ in outcomes)
            assert statuses == [200, 200, 503]
            rejection = next(item for item in outcomes if item[0] == 503)
            # The dynamic rejection keeps the connection alive for the next
            # request on the same keep-alive socket.
            assert rejection[1] is None
            assert b"Admission limit exceeded" in rejection[2]

            # One persistent keep-alive connection, judged against the live cap.
            keepalive = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            status, connection_header, _ = await asyncio.to_thread(
                _get, "127.0.0.1", port, "/fast", keepalive
            )
            assert status == 200 and connection_header is None

            control_file.write_text("1\n", encoding="utf-8")
            deadline = time.monotonic() + 5
            while gate.limit != 1 and time.monotonic() < deadline:
                await asyncio.sleep(0.05)
            assert gate.limit == 1

            holder = threading.Thread(target=_get, args=("127.0.0.1", port, "/slow?d=0.8"))
            holder.start()
            deadline = time.monotonic() + 5
            while gate.active_requests < 1 and time.monotonic() < deadline:
                await asyncio.sleep(0.02)
            assert gate.active_requests >= 1

            status, connection_header, _ = await asyncio.to_thread(
                _get, "127.0.0.1", port, "/fast", keepalive
            )
            assert status == 503
            assert connection_header is None
            assert keepalive.sock is not None  # same keep-alive socket survives

            await asyncio.to_thread(holder.join, 5)
            deadline = time.monotonic() + 5
            while gate.active_requests > 0 and time.monotonic() < deadline:
                await asyncio.sleep(0.02)

            status, _, _ = await asyncio.to_thread(_get, "127.0.0.1", port, "/fast", keepalive)
            assert status == 200
            keepalive.close()

            control_file.write_text("off\n", encoding="utf-8")
            deadline = time.monotonic() + 5
            while gate.limit is not None and time.monotonic() < deadline:
                await asyncio.sleep(0.05)
            assert gate.limit is None
            with ThreadPoolExecutor(max_workers=5) as pool:
                futures = [pool.submit(_get, "127.0.0.1", port, "/fast") for _ in range(5)]
                outcomes = await asyncio.gather(*(asyncio.wrap_future(future) for future in futures))
            assert all(status == 200 for status, _, _ in outcomes)

            assert status_file.exists()
            samples = [json.loads(line) for line in status_file.read_text().splitlines()]
            assert samples
            assert all(sample["pid"] == os.getpid() for sample in samples)
            assert any(sample["limit"] == 1 for sample in samples)
            assert any(sample["connections"] >= 1 for sample in samples)
        finally:
            server.should_exit = True
            try:
                await asyncio.wait_for(serve_task, timeout=15)
            except TimeoutError:
                serve_task.cancel()
                await asyncio.gather(serve_task, return_exceptions=True)

    # The legacy ``--ws websockets`` stack emits a DeprecationWarning at import;
    # the repository's pytest configuration turns warnings into errors, so silence
    # warnings for this self-contained runtime scenario.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        asyncio.run(scenario())
