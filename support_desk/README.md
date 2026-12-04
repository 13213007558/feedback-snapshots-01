# Support-ticket redaction for OpenAPI Core + Flask

This delivery connects one shared, whitelist-only error projection to the
**media type actually selected** by OpenAPI Core's Flask integration and to
the **schema branch** where a composed-schema error occurs. It implements the
outsourcing-support ticket flow described in task FB-20261205-WORK-57217.

## What is guaranteed

Public outputs (the Flask client error body **and** the shared ticket JSONL
record, byte-for-byte the same canonical JSON) may contain only:

- `error.stage` — `request_deserialization` | `request_schema_validation` |
  `request_parameter_validation` | `response_validation` | `request_routing`
  | `validation_error`;
- `error.media_type` — the content type actually selected for the request or
  response (`application/json`, `application/x-www-form-urlencoded`, ...);
- `error.error_type` — the openapi-core exception class name (e.g.
  `MediaTypeDeserializeError`, `InvalidRequestBody`, `InvalidData`);
- `error.findings[]` — each with `path` (JSON Pointer field path),
  `schema_path` (reviewable JSON Pointer into `contract.yaml`, including the
  failing keyword), `branch` / `branch_title` (e.g. `oneOf/0` →
  `EmailIntake`), and `error_type` (JSON Schema keyword such as `pattern`,
  `oneOf`, `type`, `required`, `enum`, `additionalProperties`).

Never emitted: raw request bytes/values, internal response data, exception
messages, `str(exc)`/`repr(exc)` output, or nested jsonschema `message`/
`instance` text. The sanitizer walks the exception chain structurally
(`__cause__`/`__context__`, `InvalidSchemaValue.schema_errors`, jsonschema
`context`) and reads only path/keyword attributes.

Internal diagnostics (`DiagnosticSink`) keep the original openapi-core
exception objects and full `traceback.format_exception` text, so the raw
chains — including the fictional values inside nested exceptions — remain
visible internally.

## Scenarios (all values fictional, prefixed `FICTIONAL_`)

1. `POST /v1/support-tickets` with malformed `application/json` bytes →
   deserialization fails inside `json.loads`
   (`RequestBodyValidationError → MediaTypeDeserializeError(value=<raw
   bytes>) → JSONDecodeError`); public stage
   `request_deserialization`, pointer `/components/schemas/JsonTicketInput`.
2. Same route with `application/x-www-form-urlencoded` form data that selects
   the `email` channel but puts a fictional value in
   `contact_email`; the `oneOf` composition fails inside branch
   `oneOf/0` (`EmailIntake`) with a nested `pattern` error carrying the value
   internally. Public finding: `/contact_email` @
   `/components/schemas/FormTicketInput/oneOf/0/properties/contact_email/pattern`.
3. `GET /v1/internal/response-preview` returns a contract-invalid 200
   (`risk_score` wrong type, missing `headline`, undeclared internal trace
   field) → response validation (`InvalidData → InvalidSchemaValue`);
   public stage `response_validation`, HTTP 500.

After the failures, a valid JSON request and a valid urlencoded form request
return `201` with the correct `media_type`, proving per-media-type handling and
absence of cross-request state.

## Ordering check

`SupportPipeline` supports `public_first` (ticket record written before the
internal diagnostic) and `diagnostic_first` (reverse). The pytest suite runs
every scenario under both orders and asserts the journal event order and that
the public envelopes are identical across orderings.

## Files

- `support_desk/contract.yaml` — OpenAPI 3.0.3 contract (two request media
  types, `oneOf` form branches, response schema, and the public error schema).
- `support_desk/contract.py` — contract loading, media-type selection, JSON
  Pointer / branch resolution.
- `support_desk/redaction.py` — whitelist projection, safe nested-exception
  walk, stage/type classification, byte/key leak checks.
- `support_desk/sinks.py` — `PublicTicketSink` (JSONL), `DiagnosticSink`
  (raw exceptions + tracebacks), `EventJournal`, `SupportPipeline` order
  control.
- `support_desk/app.py` — Flask app factory, `SupportFlaskDecorator`
  (captures validated response media type), `SanitizingTicketErrorsHandler`
  (replaces the upstream leaky `str(error)` renderer).
- `support_desk/scenarios.py` — fictional markers and real test-client
  request builders.
- `support_desk/verify.py` — end-to-end runner printing/asserting bytes,
  paths, stages and order for both orders; writes evidence to
  `support_desk_evidence/`.
- `tests/support_desk/test_support_ticket_redaction.py` — 13 pytest items
  (the three scenario tests and the ordering test each run under both emission
  orders) covering all guarantees, envelope-to-contract conformance, and an
  upstream-default leak counterexample.

## Run

```sh
# Flask is an extra dependency of this delivery (the locked baseline
# .feedback/requirements.txt only pins Werkzeug). It is already installed in
# the workspace .venv; on a fresh environment:
.venv/bin/python -m pip install -r support_desk/requirements.txt

# Full acceptance suite (the repo's default addopts need pytest-cov/asyncio
# which the baseline environment does not install, so override addopts and
# ignore the asyncio config warning exactly like the baseline command):
.venv/bin/python -m pytest -q -o addopts= tests/support_desk \
  -W ignore::pytest.PytestConfigWarning

# End-to-end evidence run (both orders; prints bytes/paths/stages and writes
# support_desk_evidence/tickets-*.jsonl, diagnostics-*.log,
# verification-report.json):
.venv/bin/python -m support_desk.verify

# Or both in one command:
./support_desk/run_checks.sh
```

The upstream Flask contrib tests still pass in this environment
(`tests/integration/contrib/flask` + `tests/unit/contrib/flask`, 26 tests)
and the locked baseline security test passes (9 tests).
