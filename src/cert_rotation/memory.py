"""Drive TLS handshakes between two memory-BIO pyOpenSSL connections.

No sockets and no network are involved.  Records keep track of the stage at
which a handshake failed, what certificate the client actually observed and
which negotiated protocol was used.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from OpenSSL.SSL import (
    Connection,
    WantReadError,
    ZeroReturnError,
)
from OpenSSL.SSL import (
    Error as SSLError,
)

from .materials import certificate_sha256_fingerprint

_MAX_HANDSHAKE_STEPS = 64


@dataclass
class HandshakeOutcome:
    """Observed result of an in-memory handshake."""

    label: str
    succeeded: bool = False
    failure_role: str | None = None
    failure_stage: str | None = None
    failure_reason: str | None = None
    negotiated_protocol: str | None = None
    client_seen_certificate_pem: bytes | None = None
    client_seen_sha256_fingerprint: str | None = None
    server_seen_sha256_fingerprint: str | None = None
    client_finished: bytes | None = None
    server_finished: bytes | None = None
    steps: int = 0
    log: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        return {
            "label": self.label,
            "succeeded": self.succeeded,
            "failure_role": self.failure_role,
            "failure_stage": self.failure_stage,
            "failure_reason": self.failure_reason,
            "negotiated_protocol": self.negotiated_protocol,
            "client_seen_sha256_fingerprint": (
                self.client_seen_sha256_fingerprint
            ),
            "server_seen_sha256_fingerprint": (
                self.server_seen_sha256_fingerprint
            ),
            "client_seen_certificate_pem": (
                self.client_seen_certificate_pem.decode("ascii")
                if self.client_seen_certificate_pem is not None
                else None
            ),
            "client_finished_hex": (
                self.client_finished.hex()
                if self.client_finished is not None
                else None
            ),
            "server_finished_hex": (
                self.server_finished.hex()
                if self.server_finished is not None
                else None
            ),
            "steps": self.steps,
            "log": list(self.log),
        }


@dataclass
class ShutdownOutcome:
    """Result of politely closing a memory-BIO connection."""

    label: str
    completed: bool
    steps: int
    log: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        return {
            "label": self.label,
            "completed": self.completed,
            "steps": self.steps,
            "log": list(self.log),
        }


def _drain_egress(source: Connection, sink: Connection) -> bytes:
    """Forward everything ``source`` has buffered toward ``sink``."""
    forwarded = bytearray()
    while True:
        try:
            chunk = source.bio_read(4096)
        except WantReadError:
            break
        forwarded.extend(chunk)
        sink.bio_write(chunk)
    return bytes(forwarded)


def _reason(error: SSLError) -> str:
    if error.args and isinstance(error.args[0], list) and error.args[0]:
        first = error.args[0][0]
        if isinstance(first, tuple) and len(first) >= 3:
            return str(first[2])
    return str(error)


def _peer_certificate(connection: Connection) -> x509.Certificate | None:
    peer = connection.get_peer_certificate()
    if peer is None:
        return None
    return peer.to_cryptography()


def run_memory_handshake(
    client: Connection,
    server: Connection,
    *,
    label: str,
) -> HandshakeOutcome:
    """Pump the two memory-BIO connections through a full TLS handshake.

    Both connections must already be in connect/accept state.  The function
    keeps driving both sides after the first failure so that TLS alerts are
    delivered and the peer's own failure stage can be recorded.
    """
    outcome = HandshakeOutcome(label=label)
    client.set_connect_state()
    server.set_accept_state()
    client_done = False
    server_done = False
    failure: tuple[str, str, SSLError] | None = None

    while outcome.steps < _MAX_HANDSHAKE_STEPS:
        made_progress = False

        for role, connection, done_flag in (
            ("client", client, client_done),
            ("server", server, server_done),
        ):
            if done_flag:
                continue
            try:
                connection.do_handshake()
            except WantReadError:
                outcome.log.append(f"{role}: wants more records")
            except SSLError as exc:
                failure = (role, "do_handshake", exc)
                outcome.log.append(f"{role}: handshake error {_reason(exc)}")
                if role == "client":
                    client_done = True
                else:
                    server_done = True
            else:
                outcome.log.append(f"{role}: handshake complete")
                if role == "client":
                    client_done = True
                else:
                    server_done = True
                made_progress = True

        client_bytes = _drain_egress(client, server)
        server_bytes = _drain_egress(server, client)
        if client_bytes or server_bytes:
            made_progress = True
            outcome.log.append(
                f"pumped client={len(client_bytes)}B "
                f"server={len(server_bytes)}B"
            )

        outcome.steps += 1

        if (client_done and server_done) or failure is not None:
            break
        if not made_progress:
            outcome.failure_stage = "stall"
            outcome.failure_reason = "no handshake progress could be made"
            outcome.failure_role = "both"
            outcome.succeeded = False
            return outcome

    if failure is not None:
        role, stage, exc = failure
        outcome.succeeded = False
        outcome.failure_role = role
        outcome.failure_stage = stage
        outcome.failure_reason = _reason(exc)
        _record_peer_failure(client, server, outcome)
        return outcome

    if not (client_done and server_done):
        outcome.succeeded = False
        outcome.failure_stage = "step_limit"
        outcome.failure_reason = "handshake did not finish within step budget"
        outcome.failure_role = "both"
        return outcome

    outcome.succeeded = True
    outcome.negotiated_protocol = client.get_protocol_version_name()
    _record_peer_certificates(client, server, outcome)
    outcome.client_finished = client.get_finished()
    outcome.server_finished = server.get_finished()
    return outcome


def _record_peer_certificates(
    client: Connection, server: Connection, outcome: HandshakeOutcome
) -> None:
    client_peer = _peer_certificate(client)
    if client_peer is not None:
        outcome.client_seen_certificate_pem = client_peer.public_bytes(
            Encoding.PEM
        )
        outcome.client_seen_sha256_fingerprint = (
            certificate_sha256_fingerprint(client_peer)
        )
    server_peer = _peer_certificate(server)
    if server_peer is not None:
        outcome.server_seen_sha256_fingerprint = (
            certificate_sha256_fingerprint(server_peer)
        )


def _record_peer_failure(
    client: Connection, server: Connection, outcome: HandshakeOutcome
) -> None:
    """Try the surviving side once more so its alert/failure is visible."""
    surviving = server if outcome.failure_role == "client" else client
    role = "server" if outcome.failure_role == "client" else "client"
    try:
        surviving.do_handshake()
    except WantReadError:
        outcome.log.append(f"{role}: waiting after peer alert")
    except SSLError as exc:
        outcome.log.append(
            f"{role}: also failed with {_reason(exc)}"
        )
    except ZeroReturnError:
        outcome.log.append(f"{role}: observed clean shutdown alert")
    else:
        outcome.log.append(f"{role}: unexpectedly completed")


def shutdown_in_memory(
    initiator: Connection,
    peer: Connection,
    *,
    label: str,
) -> ShutdownOutcome:
    """Run the two-way TLS shutdown exchange over memory BIOs.

    Returns once both sides have exchanged shutdown alerts or the step
    budget is exhausted.  It never raises on a clean ``ZeroReturnError``.
    """
    result = ShutdownOutcome(label=label, completed=False, steps=0)
    initiator_done = False
    peer_done = False

    while result.steps < _MAX_HANDSHAKE_STEPS:
        for role, connection, done_flag in (
            ("initiator", initiator, initiator_done),
            ("peer", peer, peer_done),
        ):
            if done_flag:
                continue
            try:
                connection.shutdown()
            except WantReadError:
                result.log.append(f"{role}: shutdown wants more records")
            except ZeroReturnError:
                result.log.append(f"{role}: shutdown alert received")
                if role == "initiator":
                    initiator_done = True
                else:
                    peer_done = True
            except SSLError as exc:
                result.log.append(f"{role}: shutdown error {_reason(exc)}")
                if role == "initiator":
                    initiator_done = True
                else:
                    peer_done = True
            else:
                result.log.append(f"{role}: shutdown sent")
                if role == "initiator":
                    initiator_done = True
                else:
                    peer_done = True

        forwarded = (
            _drain_egress(initiator, peer)
            + _drain_egress(peer, initiator)
        )
        result.steps += 1
        if initiator_done and peer_done:
            result.completed = True
            return result
        if not forwarded and (initiator_done or peer_done):
            continue
        if not forwarded and result.steps > 1:
            break

    result.completed = initiator_done and peer_done
    return result
