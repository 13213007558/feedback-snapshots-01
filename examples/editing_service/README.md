# Namespace session end and reclamation boundary

A reference editing service built on python-socketio that fixes the retention
boundary between two namespaces sharing one Engine.IO connection:

- `/edit` — short-lived editing profiles. The profile belongs to one namespace
  session (a Socket.IO `sid` backed by one Engine.IO session). Every session
  opens a generation lease; ending the namespace session revokes the lease and
  removes the `/edit` key from the live Engine.IO session
  (`server.eio.sockets[eio_sid].session`). Deferred callbacks carry their lease
  and are fenced before writing.
- `/draft` — approved recovery drafts with an independent, longer retention
  window (`TtlStore` with its own clock/TTL). Draft state is not stored in the
  Socket.IO session, so ending or reconnecting `/edit` leaves drafts readable
  and writable under their own rules.

## The race this pins

1. A client connects to `/edit` and `/draft` on one Engine.IO connection.
2. `edit_update` applies the profile and schedules a deferred commit that blocks
   on a `CallbackGate` (the "pending old callback").
3. The old connection/namespace session is destroyed while the callback is still
   suspended; the `/edit` generation is revoked and its Engine.IO namespace
   data is reclaimed.
4. The client reconnects (new Engine.IO session, or a new `/edit` session on the
   same transport) and reads `/edit` — nothing is there — while `/draft` reads
   and writes normally.
5. The old callback resumes. Its lease no longer matches the live generation,
   so `publish_edit()` raises `SessionReclaimedError` (or
   `RetentionExpiredError` when the short TTL has elapsed) and performs no
   write. The exception is captured in `EditingService.callback_errors`; the
   ended/expired profile never reappears in the new Engine.IO session or in the
   profile store.

Without the explicit reclaim and lease fence, the `/edit` dictionary persists
inside the shared Engine.IO session across a namespace reconnect and a stale
callback can republish the reclaimed profile into the new session (see the
characterization in `tests/test_session_lifecycle.py`).

## Run the acceptance suite

From the repository root with the locked environment:

```sh
.venv/bin/python -m pytest tests/test_session_lifecycle.py -v
```

The eight in-process tests drive the real `socketio.Server` packet pipeline and
the real `engineio.Socket.session` dictionaries without opening a TCP port. The
two `test_real_websocket_*` tests additionally start a threaded WSGI server on
`127.0.0.1` and drive it with a raw Socket.IO v4 client over WebSocket
(`simple-websocket`); they skip with a clear reason when loopback binding is
denied by the sandbox.

## Run the standalone evidence script

```sh
.venv/bin/python examples/editing_service/acceptance.py
# force the network-free packet driver:
.venv/bin/python examples/editing_service/acceptance.py --inprocess
```

The script prints the fixed event ordering, the old/new Engine.IO sids and
generations, the actual Engine.IO session data after the stale callback
resumes, and the contained callback exception. It exits `0` only when every
invariant holds. In a sandbox without local binding it reports the `EPERM` and
automatically runs the same scenario through the in-process driver.

## Files

- `src/socketio/editing_service.py` — `SessionLease`,
  `NamespaceSessionGuard` (generation fencing), `TtlStore` (independent
  retention), `CallbackGate` (ordering control), `reclaim_namespace_session`,
  and `EditingService` (the two-namespace service and handlers).
- `tests/test_session_lifecycle.py` — unit, in-process end-to-end, and real
  loopback WebSocket acceptance tests.
- `examples/editing_service/acceptance.py` — standalone ordered-evidence runner.
