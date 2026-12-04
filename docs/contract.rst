.. _contract:
.. currentmodule:: flask_smorest

Response Contract Checking
==========================

flask-smorest publishes a response contract (status code, media type and
schema) for each operation. When ``CONTRACT_CHECK_ENABLED`` is set in the
application configuration, the :class:`Api` extension additionally checks the
responses actually sent against those contracts and accumulates a report.

The check is opt-in and observational. Flask sends the response exactly as
usual: the extension only wraps the response iterable to watch the chunks
Flask sends. It never iterates the application stream on its own and it never
closes it itself; a ``close`` call is merely forwarded.

.. code-block:: python

    class AppConfig:
        API_TITLE = "API"
        API_VERSION = "1"
        OPENAPI_VERSION = "3.0.2"
        CONTRACT_CHECK_ENABLED = True
        CONTRACT_CHECK_REPORT_PATH = "contract_report.json"

When a config prefix is used, the keys are prefixed like every other
``Api`` parameter (for instance ``V1_CONTRACT_CHECK_ENABLED``).

How a response is checked
-------------------------

Each response goes through the following stages, in order, and the first
failing stage becomes the ``failure_stage`` of the record:

1. ``operation``: the endpoint and HTTP method match a documented operation;
2. ``status``: the response status code is declared on that operation;
3. ``media_type``: the response media type matches the selected declaration
   (a genuinely empty response does not negotiate a media type);
4. ``body`` / ``stream``: the body is compared with the declared schema.

The selected declaration always follows the response that was actually
selected at runtime, including alternate responses documented with
:meth:`Blueprint.alt_response <Blueprint.alt_response>`. Two blueprints may
use the same schema class: each operation is resolved independently through
its endpoint.

Body sources and verdicts
-------------------------

The ``body_source`` field tells how the body was produced:

- ``serialized``: the view returned plain data serialized by
  :meth:`Blueprint.response <Blueprint.response>`. The serialized payload is
  recorded as evidence and is conformant by construction.
- ``direct_response``: the view returned a Flask
  :class:`~werkzeug.Response` object. Its JSON body is validated against the
  declared marshmallow schema.
- ``streamed``: the response is iterated on demand. Only the chunks actually
  sent are used as evidence. The extension never pulls extra chunks.
- ``empty``: no body was sent, as declared (typically a ``204`` response).

The possible ``verdict`` values are:

- ``confirmed``: the complete body matches the declaration;
- ``empty_confirmed``: a legitimate empty body;
- ``stream_truncated``: the client stopped consuming a stream before the
  application iterator was exhausted. The evidence only covers the chunks
  that were actually sent, so full conformance cannot be asserted;
- ``mismatch``: a stage failed (the failure and its details are in
  ``failure_stage`` and ``errors``);
- ``undeclared``: the operation or status code is not part of the contract;
- ``unobservable``: a direct passthrough response (such as a file download)
  cannot be wrapped, so status and media type were checked but the body itself
  was not inspected.

Report
------

The in-memory report is available through
:meth:`Api.contract_report <Api.contract_report>` at any time. When
``CONTRACT_CHECK_REPORT_PATH`` is set, the same report is also written to that
JSON file (atomically) after each response is finalized.

Each record carries:

- ``request_id``, ``path``, ``method``, ``endpoint`` and the resolved
  ``operation`` identity (blueprint, endpoint, method, path);
- the ``actual`` status code and media type and the
  ``selected_declaration`` used for the check;
- the ordered ``stages`` results, the ``failure_stage`` and ``errors``;
- ``body_evidence`` (payload or observed stream preview, chunk count, bytes
  sent) and the low-level ``iteration_log`` with one entry per observed chunk
  and the ``closed_after_exhaustion`` / ``closed_before_exhaustion`` event.

This makes every conclusion traceable from the report back to a specific
operation and, on failure, to the stage that rejected it.
