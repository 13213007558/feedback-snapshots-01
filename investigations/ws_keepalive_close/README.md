# WebSocket keepalive / close forensics

Two incident timelines plus one control, replayed against websockets' real
`Connection`, `ServerProtocol`, and keepalive task. Inputs are control frames
only. No production payload is used or stored: the harness hashes/drops data
frame logs and records only opcodes and byte counts.

## Reproduce

```sh
.venv/bin/python -m investigations.ws_keepalive_close.replay
.venv/bin/python -m unittest investigations.ws_keepalive_close.test_replay -v
```

Reports land in `out/` as JSON and Markdown. `fixtures/` holds the normalized
evidence sequence used by the golden test.

## The two incident timelines

Both start from the same alert (`keepalive failed`) and the same browser-side
claim (`we sent a close`), but the server evidence differs:

| Field | conn-a | conn-b |
|---|---|---|
| Last confirmed heartbeat | `hb-01` (`pong_received`) | `hb-01` (`pong_received`) |
| Last Ping sent | `hb-02`, unanswered | `hb-02`, unanswered |
| Remote CLOSE accepted by protocol | no | yes, 1000 `bye` |
| Close direction | unknown | `remote_then_local` |
| Remote EOF / local abort | EOF observed, no local abort | no EOF, local abort |
| `close_code` reported | 1006 | 1000 |
| `close_exception` | `sent 1011 ...; no close frame received` | `received 1000 ...; then sent 1000 ...` |

`conn-a`: the ping timeout fired first, `fail(1011)` sent a local CLOSE and
half-closed TCP. The browser's CLOSE then arrived and hit `discard()`, so the
protocol never recorded it. The server then saw EOF. The browser claim is
consistent with the bytes but is not provable from server state.

`conn-b`: the browser CLOSE was parsed and echoed before the timeout, so the
close was confirmed in both directions. The still-pending keepalive ping timed
out during `CLOSING`; `fail(1011)` was a no-op, and the close deadline expired
inside the keepalive's `send_context()`, aborting TCP locally because the
browser never sent FIN. The alert is a false positive for the WebSocket close
itself.

`conn-c` is the control: TCP EOF with no CLOSE frame. It shows what a genuinely
missing close looks like, so `conn-a` is not misread as the same thing.

## Triage fields, in reading order

1. `last_confirmed_heartbeat.id` — last Ping with a matching Pong. The last
   moment the path was proven alive.
2. `last_ping_sent.id` — first unanswered Ping. The gap is the only interval
   the heartbeat actually tested.
3. `close_direction.remote_close` — the remote CLOSE the protocol accepted,
   or `null`.
4. `close_direction.order` — `remote_then_local`, `local_then_remote`, or
   `null` when one side is missing.
5. `tcp.remote_eof_observed` / `tcp.local_abort` — TCP evidence, independent
   of the WebSocket close handshake.

## The explicit field when the remote action can't be determined

Emit exactly:

```json
{
  "remote_close": "undetermined",
  "remote_close_reason": "inbound_close_arrived_after_local_fail_discarded"
}
```

Meaning: a remote CLOSE may have reached the host, but websockets had already
called `fail()` and switched the parser to `discard()` per RFC 6455 7.1.7.
It cannot be recovered from `close_rcvd`. Do not escalate this as a browser
bug without a browser log or a packet capture.

Use the sibling values so the field is unambiguous:

- `observed` — the protocol parsed the remote CLOSE before teardown.
- `not_observed` — TCP ended without a parsed CLOSE; still not proof of absence.
- `undetermined` — evidence is missing in a way that prevents both conclusions.

`remote_close_proven_absent` is `false` in every replay. Server state alone
cannot prove the peer never sent a close: frames can be lost, and `fail()`
discards anything that arrives after the local verdict.

## What cannot be concluded

- `no close frame received` does not prove the peer sent no close frame.
  After a local `fail()`, the parser discards it (RFC 6455 7.1.7).
- `close_code == 1006` is synthesized locally for "no close frame accepted";
  it is not a code received from the peer. `close_code` is the *received*
  code even when the local close frame carries 1011.
- A keepalive timeout is a local clock expiry. It proves silence for
  `ping_timeout` on the server's read path, not which hop broke and not that
  the peer was dead.
- A clean `close_code == 1000` plus `order == remote_then_local` means the
  WebSocket close succeeded. If an alert or abort follows, investigate TCP
  teardown (missing FIN, middlebox, `close_timeout` enforcement), not the
  close handshake.
