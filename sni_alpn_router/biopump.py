"""In-memory BIO transport and interleaved handshake driver.

pyOpenSSL 26 creates a server/client ``Connection`` without a socket with two
internal ``BIO_s_mem`` objects:

* ``bio_write(bytes)`` injects bytes that OpenSSL should read (incoming wire);
* ``bio_read(n)`` drains bytes OpenSSL produced (outgoing wire).

A pair of Connections is therefore wired by shuttling drained bytes from one
side's outgoing BIO into the other side's incoming BIO.  ``run_interleaved``
advances every pair one handshake step per round in round-robin order, so the
three handshakes (two SNI + one default) make progress interleaved rather than
running one to completion first.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from OpenSSL import SSL

BIO_CHUNK = 65536
RECV_CHUNK = 4096
MAX_ROUNDS = 300
MAX_IO_STEPS = 16


def drain_outgoing(conn: SSL.Connection) -> bytes:
    """Drain all TLS records currently queued in a Connection's output BIO."""
    chunks: list[bytes] = []
    while True:
        try:
            chunk = conn.bio_read(BIO_CHUNK)
        except SSL.WantReadError:
            break
        except SSL.WantWriteError:
            break
        if not chunk:
            break
        chunks.append(chunk)
    return b"".join(chunks)


def pump_pair(client: SSL.Connection, server: SSL.Connection) -> int:
    """Move queued wire bytes both directions between a BIO pair.

    Returns the number of bytes moved.
    """
    moved = 0
    client_to_server = drain_outgoing(client)
    if client_to_server:
        server.bio_write(client_to_server)
        moved += len(client_to_server)
    server_to_client = drain_outgoing(server)
    if server_to_client:
        client.bio_write(server_to_client)
        moved += len(server_to_client)
    return moved


def _step_handshake(conn: SSL.Connection) -> bool:
    """Run one OpenSSL handshake step.

    Returns ``True`` when ``do_handshake`` returned normally, which means
    ``SSL_do_handshake`` reported completion for this side.  ``WantRead`` /
    ``WantWrite`` mean the step is parked waiting for the peer's next flight.
    """
    try:
        conn.do_handshake()
    except (SSL.WantReadError, SSL.WantWriteError):
        return False
    return True


@dataclass
class BioPair:
    """One client/server Connection pair wired through memory BIOs."""

    label: str
    client: SSL.Connection
    server: SSL.Connection
    client_done: bool = False
    server_done: bool = False
    rounds_used: int = 0


def run_interleaved(
    pairs: list[BioPair],
    *,
    router: Any | None = None,
    max_rounds: int = MAX_ROUNDS,
) -> list[dict[str, Any]]:
    """Advance all pairs round-robin until every handshake completes.

    The router (if given) gets ``current_round`` set so its callback trace can
    show which advancement round each SNI/ALPN callback belonged to.
    """
    timeline: list[dict[str, Any]] = []
    for round_number in range(1, max_rounds + 1):
        if router is not None:
            router.current_round = round_number
        bytes_moved = 0
        for pair in pairs:
            # Deliver flights produced after the previous round's steps.
            bytes_moved += pump_pair(pair.client, pair.server)

            if not pair.client_done:
                pair.client_done = _step_handshake(pair.client)
            if not pair.server_done:
                pair.server_done = _step_handshake(pair.server)

            # Deliver the flights this round's steps just produced.
            bytes_moved += pump_pair(pair.client, pair.server)
            pair.rounds_used += 1

        state_snapshot = [
            {
                "label": pair.label,
                "client_done": pair.client_done,
                "server_done": pair.server_done,
            }
            for pair in pairs
        ]
        timeline.append(
            {
                "round": round_number,
                "bytes_moved": bytes_moved,
                "states": state_snapshot,
            }
        )

        if all(pair.client_done and pair.server_done for pair in pairs):
            if router is not None:
                router.current_round = None
            return timeline

    unfinished = [
        (pair.label, pair.client_done, pair.server_done) for pair in pairs
    ]
    raise RuntimeError(f"memory-BIO handshakes did not finish: {unfinished}")


def _recv_until_data(conn: SSL.Connection, peer: SSL.Connection) -> bytes:
    """Read decrypted application bytes, pumping the BIO pair as needed."""
    for _ in range(MAX_IO_STEPS):
        try:
            chunk = conn.recv(RECV_CHUNK)
        except SSL.WantReadError:
            pump_pair(conn, peer)  # direction is irrelevant: pumps both ways
            continue
        if chunk:
            return chunk
    raise RuntimeError("TLS application read made no progress")


def business_exchange(router: Any, pair: BioPair, request: bytes) -> bytes:
    """Run the marker business protocol over an established BIO TLS pair.

    The server side asks the router to render the real business entry marker
    using the site the SNI handshake finally selected and the live ALPN value.
    """
    client, server = pair.client, pair.server

    client.sendall(request)
    pump_pair(client, server)

    request_bytes = _recv_until_data(server, client)

    reply = router.render_business_reply(server, request_bytes)
    server.sendall(reply)
    pump_pair(server, client)

    return _recv_until_data(client, server)


def parse_marker_document(blob: bytes) -> dict[str, str]:
    """Parse the simple ``KEY: value`` marker reply into a mapping."""
    markers: dict[str, str] = {}
    for line in blob.decode("utf-8", errors="replace").splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            markers[key.strip()] = value.strip()
    return markers
