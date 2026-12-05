"""Real-TCP example: run the SNI/ALPN router behind a normal listening socket.

The reusable wiring is exactly ``SniAlpnRouter.entry_context``: every accepted
socket becomes a pyOpenSSL ``Connection`` on that entry Context, the SNI
callback switches the connection to the site Context, and ALPN is decided by
that final site Context.  The memory-BIO verification in
``verify_sni_alpn.py`` exercises the same router code without any socket; this
module shows the production-shaped accept loop and the per-connection business
marker exchange.

Run:
    ./.venv/bin/python -m sni_alpn_router.proxy_server --host 127.0.0.1 --port 8443

Then probe from another shell (the demo speaks the line marker protocol):
    ./.venv/bin/python - <<'PY'
    import socket
    from OpenSSL import SSL
    ctx = SSL.Context(SSL.TLS_CLIENT_METHOD)
    ctx.set_alpn_protos([b"h2", b"http/1.1"])
    raw = socket.create_connection(("127.0.0.1", 8443))
    conn = SSL.Connection(ctx, raw)
    conn.set_connect_state()
    conn.set_tlsext_host_name(b"site-a.internal")
    conn.do_handshake()
    print("ALPN:", conn.get_alpn_proto_negotiated())
    conn.sendall(b"BUSINESS-PROBE manual site-a\n")
    print(conn.recv(4096).decode())
    PY
"""

from __future__ import annotations

import argparse
import socket
import threading
from typing import Any

from OpenSSL import SSL

from .materials import ensure_shared_material
from .router import HandshakeRecord, SniAlpnRouter
from .scenario import build_reference_router


def handle_client(
    raw_socket: socket.socket,
    router: SniAlpnRouter,
    *,
    label: str | None = None,
) -> HandshakeRecord:
    """Drive one accepted TCP connection through the router and marker probe.

    The caller owns closing ``raw_socket``.  Returns the archived
    :class:`HandshakeRecord` with SNI, final Context owner, negotiated ALPN and
    business entry marker.
    """
    peer = (
        f"{raw_socket.getpeername()}"
        if raw_socket.family != socket.AF_UNIX
        else "unix"
    )
    record_label = label or f"tcp-{peer}"
    tls_conn = SSL.Connection(router.entry_context, raw_socket)
    tls_conn.set_accept_state()
    record = router.track(tls_conn, record_label)

    try:
        tls_conn.do_handshake()
    except SSL.Error as exc:
        record.error = f"handshake failed: {exc!r}"
        router.finish_record(tls_conn)
        return record

    try:
        request = tls_conn.recv(4096)
        if request:
            reply = router.render_business_reply(tls_conn, request)
            tls_conn.sendall(reply)
    except SSL.Error as exc:
        record.error = f"business exchange failed: {exc!r}"
    finally:
        try:
            tls_conn.shutdown()
        except SSL.Error:
            pass

    return router.finish_record(tls_conn)


def _serve_forever(host: str, port: int, router: SniAlpnRouter) -> None:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((host, port))
    listener.listen(128)
    print(f"[proxy] TLS+SNI/ALPN router listening on {host}:{port}")
    print(
        "[proxy] SNI names: site-a.internal (h2 first), "
        "site-b.internal (http/1.1 first); no/unknown SNI -> default"
    )
    try:
        while True:
            raw_socket, address = listener.accept()
            thread = threading.Thread(
                target=_handle_thread,
                args=(raw_socket, router, address),
                daemon=True,
            )
            thread.start()
    except KeyboardInterrupt:
        print("\n[proxy] shutting down")
    finally:
        listener.close()


def _handle_thread(
    raw_socket: socket.socket,
    router: SniAlpnRouter,
    address: Any,
) -> None:
    try:
        record = handle_client(raw_socket, router, label=f"tcp-{address}")
        print(
            f"[proxy] {record.label}: sni={record.sni!r} "
            f"final_site={record.final_site_id} "
            f"alpn_owner={record.alpn_callback_owner} "
            f"server_alpn={record.server_negotiated!r} "
            f"entry={record.business_entry_marker}"
            + (f" error={record.error}" if record.error else "")
        )
    except Exception as exc:  # - keep accept loop alive
        print(
            f"[proxy] connection from {address} failed: {type(exc).__name__}: {exc}"
        )
    finally:
        try:
            raw_socket.close()
        except OSError:
            pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SNI/ALPN router demo proxy")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument(
        "--material-dir",
        default=None,
        help="directory for shared cert/key (generated if absent)",
    )
    args = parser.parse_args(argv)

    cert_path, key_path = ensure_shared_material(args.material_dir)
    router = build_reference_router(str(cert_path), str(key_path))
    _serve_forever(args.host, args.port, router)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
