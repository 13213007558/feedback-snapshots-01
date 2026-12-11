Terminal notification gateway
=============================

One process serves two generations of terminals over WebSocket subprotocols
``terminal.v1`` and ``terminal.v2``. The allowlist can be changed at runtime,
in the same process, without restarting.

Failure mode being fixed
------------------------

Operators adjusted the allowlist while a client was waiting for an external
handshake check. The client had already chosen a subprotocol, but the
application handler read the live allowlist when it encoded the first
notification. The client received a notification in a version it couldn't
process. Established terminals kept working because their first message had
already been delivered.

Design
------

* ``websockets`` captures an immutable ``SubprotocolSnapshot`` when each
  connection is created. Subprotocol negotiation reads the snapshot, and
  application code reads ``ServerConnection.config`` -- the same snapshot.
  An update or rollback therefore cannot change an in-flight handshake.
* ``Gateway.update_allowlist()`` and ``Gateway.rollback_allowlist()`` change
  the configuration for new connections only. Established sessions, including
  their sequence numbers, keep running.
* ``Gateway.select_subprotocol()`` uses ``connection.config`` instead of the
  live list passed to ``serve``.
* ``Gateway.process_request()`` only runs the external validation; the
  snapshot was captured before it. If the client disconnects while validation
  is pending, the hook is cancelled and the transport is released.
* Rejected handshakes are recorded with their status, reason, requested and
  allowed subprotocols, and the generation used for the decision. They are
  available from ``Gateway.session_state()`` and ``server.rejections``.

Acceptance mapping
------------------

* Same PID update and rollback: ``update_allowlist``/``rollback_allowlist``
  mutate the server configuration in place.
* Started sessions aren't switched: the snapshot is per connection and never
  reassigned.
* Handshake-to-first-message version consistency:
  ``handle_connection`` encodes with ``connection.subprotocol`` and verifies it
  against ``connection.config``.
* Healthy terminals reconnect concurrently: new connections always read the
  current configuration under a lock and never see a partial update.
* Rejection reasons are queryable: ``session_state().last_rejection``; the
  full record includes status, reason, requested and allowed subprotocols, and
  the generation used for the decision.
* Handshake resources return within two seconds after cancellation:
  cancellation aborts the transport and cancels the pending hook.

Running
-------

From the repository root::

    python -m unittest discover -s terminal_gateway/tests -t . -p "test_*.py"
    python -m terminal_gateway.demo
    python -m terminal_gateway.acceptance
