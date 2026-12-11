Rule-generation pinned WebSocket sessions for Falcon ASGI
=========================================================

One Falcon ASGI process exposes two WebSocket entries for a control system:

* ``/ws/producer`` (role ``producer``) — the production stream. It always
  speaks the stable ``standard-v2`` wire convention and must stay complete
  and ordered across configuration changes.
* ``/ws/console`` (role ``console``) — the operator console. During the
  trial rule era (generation ``1``, rule ``trial-v1``) it speaks the legacy
  ``trial-v1`` convention; after the trial rule is withdrawn in place
  (generation ``2``, rule ``standard-v2``) new console handshakes speak
  ``standard-v2``, the same convention as the production stream.

The package is a self-contained reference fix plus an executable acceptance
harness. It does **not** modify the Falcon framework sources; it uses the
public ``falcon.asgi.App`` / ``WebSocket`` API.

The incident being fixed
------------------------

With the trial processing rule still active, a long-lived console connection
continuously streamed state. When the trial rule was withdrawn at the update
point, a naive service read the *current* global rule while encoding or
decoding frames on that already established connection, so its frames were
occasionally interpreted with the newer production convention. The status
page also labelled the connection with the old rule while the control plane
reported the new one, so handshake attribution, send sequence numbers and
exit events no longer agreed.

Root cause
----------

The rule configuration has a lifetime (a mutable global swapped at update
time) that is shorter than the WebSocket session lifetime. A session must
capture an immutable rule generation at its handshake and use that same
object for every frame of its life. The swap may only affect handshakes that
complete afterwards, and old-generation console sessions must be ended
through their own original rule's termination protocol.

Design
------

* ``generations.py`` — ``RuleGeneration`` is an immutable snapshot of a rule
  era with convention-specific frame builders (``hello`` / ``state`` /
  ``trial.retired`` / ``pong``) and client-frame parsing. ``RuleRegistry``
  performs an atomic, monotonic ``withdraw_trial()`` / ``publish()`` swap.
  A ``Session`` stores one pinned ``RuleGeneration`` for its whole lifetime;
  nothing looks up the current registry per frame.
* ``hub.py`` — ``Session`` is the per-connection actor: it completes the
  handshake (and writes attribution response headers), runs one FIFO sender
  and one receiver task, assigns a contiguous per-connection ``seq`` at
  enqueue time, and drains its queue before the graceful close. ``Hub``
  fans canonical ticks out to all sessions independently.
* ``backlog.py`` — ``BufferBudget`` reserves the exact UTF-8 byte length of
  every queued/in-flight frame and releases it only after the ASGI send
  completes (or teardown). A global 12 MiB cap and a per-session fair quota
  (``12 MiB // 32``) are enforced. When a session exceeds its quota **that
  session** is closed with WebSocket ``1013`` and an attributed exit event;
  healthy sessions and the fan-out of other sessions are never blocked or
  closed because of it.
* ``trace.py`` — ``TraceRecorder`` emits one ``TRACE event=... key=value``
  line per handshake/send/exit/switch (and JSONL optionally).
  ``validate_trace`` proves: exactly one handshake and one exit per session;
  role/generation attribution identical on every event; send sequences are
  a contiguous ``1..N`` prefix; exit is ordered after the last send; and
  handshakes bracket a changed rule switch with the pinned generation.
* ``service.py`` — ``RuleSwitchService.create_app()`` builds the Falcon app
  with ``GET /status`` (JSON), ``GET /status/page`` (HTML status page),
  ``POST /admin/rules`` (``{"action": "withdraw_trial"}``, in place) and
  the two WebSocket routes.
* ``server.py`` — ``start_server()`` async context manager for tests/probes
  and ``python -m rule_generation.server`` for a standalone process.
* ``acceptance.py`` / ``demo.py`` — real Uvicorn + real ``websockets``
  clients scenario and the 32-session load gate.

Attribution visible on the terminal and the wire
-----------------------------------------------

At handshake the server returns headers (ASGI spec 2.4 under Uvicorn)::

    x-rule-generation: 1|2
    x-rule-id: trial-v1|standard-v2
    x-wire-protocol: trial-v1|standard-v2
    x-endpoint: /ws/console|/ws/producer
    x-session-id: <12 hex chars>

Every server frame also carries the attribution in its JSON body:

* standard convention (producer and gen-2 console)::

    {"type":"hello|state|pong","protocol":"standard-v2","rule":...,"role":...,
     "session":...,"seq":<contiguous per connection>,"tick":<business tick>, ...}

* trial convention (gen-1 console only)::

    {"v":1,"type":"trial.hello|trial.state|trial.pong|trial.retired",
     "protocol":"trial-v1","rule":"trial-v1","role":"console","session":...,
     "n":<contiguous per connection>,"tick":...,"phase":...,"score":...}

When the trial rule is withdrawn, every active gen-1 console session is
retired under the old rule: any already queued trial frames are drained in
FIFO order, then a ``trial.retired`` terminal frame carrying the final ``n``
is sent, followed by WebSocket close ``1000`` with reason
``trial_rule_withdrawn``. Gen-2 console sessions and all producers stay
open and keep receiving.

The status endpoint returns the coherent picture the old status page lacked::

    GET /status -> {
      "current_generation": 2, "current_rule": "standard-v2",
      "current_console_protocol": "standard-v2",
      "rules": [...], "pid": ..., "tick": ...,
      "session_count": N, "backlog_bytes": ...,
      "peak_backlog_bytes": ..., "budget_limit_bytes": 12582912,
      "sessions": [{"session_id","role","endpoint","pinned_generation",
                     "rule_id","protocol","state","sent","received",
                     "queued_bytes","ack_seq"}, ...]
    }

Running
-------

From the repository root (the prepared virtualenv already contains Falcon,
Uvicorn and ``websockets``)::

    # Unit + integration tests (same command used by the review harness)
    python -m unittest discover -s rule_generation/tests -t . -p 'test_*.py' -v

    # Full end-to-end scenario with the terminal attribution trace
    python -m rule_generation.demo

    # Machine-readable acceptance runner (exit 0 only when every check passes)
    python -m rule_generation.acceptance

    # Standalone service for an independent probe / terminal capture
    python -m rule_generation.server --host 127.0.0.1 --port 8765
    # then:  POST http://127.0.0.1:8765/admin/rules
    #        GET  http://127.0.0.1:8765/status
    #        ws://127.0.0.1:8765/ws/producer
    #        ws://127.0.0.1:8765/ws/console

The demo and acceptance runner start Uvicorn on an ephemeral loopback port
in-process, open real WebSocket clients, perform the switch over HTTP on a
worker thread (so the co-hosted server event loop is never blocked), and
print a ``RULE GENERATION ACCEPTANCE`` block ending with ``ACCEPTANCE_OK``.

Acceptance mapping and measured evidence
-----------------------------------------

Measured in the supplied Linux lab container (Python 3.13, Uvicorn 0.56,
websockets 17.4), 26 tests pass in ~5.3 s and the demo passes all 24 checks
in ~4 s (three consecutive unittest rounds and a pytest run are green):

* In-place switch without restart / same serving process: the POST
  ``/admin/rules`` atomically moves generation 1 -> 2; the demo asserts the
  switch response and the server PID/process continuity.
* Old console ends under the original rule: the gen-1 client receives 31
  trial-v1 frames with ``n = 1..31`` contiguous, the last frame is
  ``trial.retired``, and the close code is ``1000``.
* New connections use the current rule: post-switch console handshake
  headers and frames pin ``gen=2`` / ``standard-v2``; a ping gets a
  same-sequence pong.
* Producers receive the stream completely: three producers connected before
  the switch keep contiguous transport ``seq`` and consecutive business
  ``tick`` runs across the update point (no gaps).
* Terminal attribution consistency: ``validate_trace`` reports
  ``ok=true`` for 37 handshakes / 5317 sends / 37 exits, every event matching
  its handshake role and pinned generation.
* 32-session load backlog: exactly 32 concurrent sessions (16 producers +
  16 consoles) over 227 ticks recorded a peak accounted outbound backlog of
  ``6096`` bytes, far below the ``12 MiB`` cap; all 32 streams kept
  contiguous sequences and consecutive ticks. Unit tests additionally
  prove the hard byte cap, per-session quota rejection, budget release on
  teardown, and that a stalled/over-budget session is closed with 1013
  while a healthy session keeps every frame.

Code style
----------

``ruff check rule_generation`` and ``ruff format --check rule_generation``
are clean with the repository ``pyproject.toml`` settings (single quotes,
88 columns, Python 3.9 target); ``mypy --strict`` is clean on the nine
non-test modules.
