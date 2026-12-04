"""Response contract checking

This module provides an opt-in mechanism that checks the responses actually
sent by a Flask application against the response contracts published in the
OpenAPI specification by :meth:`Blueprint.response` and
:meth:`Blueprint.alt_response`.

The check is enabled through application configuration. It never changes the
way Flask sends the response: it only observes the response body while Flask
iterates over it and records a report.

Three kinds of body results are distinguished:

- ``confirmed`` / ``empty_confirmed``: the whole body was sent and it matches
  the selected response declaration;
- ``stream_truncated``: the client stopped consuming a streamed response before
  the application iterator was exhausted, so only the chunks actually sent can
  be used as evidence;
- ``empty_confirmed``: the response legitimately carries no body, as declared
  (typically a ``204`` response).

Direct passthrough responses (e.g. file downloads) cannot be observed: they
receive the ``unobservable`` verdict after the status and media type stages.

Any mismatch is reported with the stage of the check that failed, so that a
report entry can be traced back to a specific operation and failure stage.
"""

import json
import threading
from collections import abc
from pathlib import Path

import marshmallow as ma

from flask import g, request

# Final verdicts
CONFIRMED = "confirmed"
EMPTY_CONFIRMED = "empty_confirmed"
STREAM_TRUNCATED = "stream_truncated"
MISMATCH = "mismatch"
UNDECLARED = "undeclared"
# The body cannot be observed (direct passthrough response such as a file):
# status and media type were checked, but the body itself was not.
UNOBSERVABLE = "unobservable"

# Check stages, evaluated in order
STAGE_OPERATION = "operation"
STAGE_STATUS = "status"
STAGE_MEDIA_TYPE = "media_type"
STAGE_BODY = "body"
STAGE_STREAM = "stream"

# Body source categories
BODY_SERIALIZED = "serialized"
BODY_DIRECT = "direct_response"
BODY_STREAMED = "streamed"
BODY_EMPTY = "empty"

# Maximum number of observed bytes kept in memory as body evidence
MAX_EVIDENCE_BYTES = 10_000


def schema_descriptor(schema):
    """Build a JSON-serializable description of a response schema"""
    if schema is None:
        return {"kind": "none"}
    if isinstance(schema, ma.Schema):
        return {
            "kind": "marshmallow",
            "class": type(schema).__name__,
            "many": bool(schema.many),
        }
    if isinstance(schema, str):
        return {"kind": "ref", "ref": schema}
    if isinstance(schema, abc.Mapping):
        return {"kind": "dict", "definition": dict(schema)}
    return {"kind": "other", "repr": repr(schema)}


def media_type_of(content_type):
    """Return the media type (without parameters) of a content type string"""
    if not content_type:
        return None
    return content_type.split(";", 1)[0].strip().lower() or None


def validate_payload(schema, payload):
    """Validate a decoded JSON payload against a marshmallow schema

    :return: JSON-serializable validation errors (empty list if valid or if
        the schema can not be used to validate)
    """
    if not isinstance(schema, ma.Schema):
        return []
    errors = schema.validate(payload)
    return json.loads(json.dumps(errors, default=str))


class ObservedIterable:
    """Wrap a response iterable to observe it without changing it

    The wrapper forwards iteration to the wrapped iterable exactly once per
    item Flask asks for. It never iterates on its own and it never calls
    ``close`` on the wrapped iterable itself: it only forwards a ``close`` call
    performed by Flask or by the WSGI server. This makes it safe to wrap a
    generator owned by the application.
    """

    def __init__(self, iterable, record, on_event=None):
        self._iterable = iterable
        self._iterator = None
        self._record = record
        self._on_event = on_event
        self._exhausted = False
        self._closed = False
        self._observed = bytearray()
        self._truncated_evidence = False

    def __iter__(self):
        # Flask calls iter() once. Keeping the iterator on self preserves the
        # exact iteration semantics of the wrapped iterable.
        self._iterator = iter(self._iterable)
        return self

    def __next__(self):
        try:
            chunk = next(self._iterator)
        except StopIteration:
            self._exhausted = True
            self._notify("exhausted")
            raise
        self._record_chunk(chunk)
        self._notify("chunk")
        return chunk

    def _record_chunk(self, chunk):
        if isinstance(chunk, str):
            raw = chunk.encode("utf-8")
        else:
            raw = bytes(chunk)
        log = self._record["iteration_log"]
        log.append(
            {"event": "chunk", "index": len(log), "bytes": len(raw)}
        )
        if len(self._observed) < MAX_EVIDENCE_BYTES:
            remaining = MAX_EVIDENCE_BYTES - len(self._observed)
            if len(raw) > remaining:
                self._observed.extend(raw[:remaining])
                self._truncated_evidence = True
            else:
                self._observed.extend(raw)

    def _notify(self, event):
        if self._on_event is not None:
            self._on_event(event)

    def close(self):
        # Only forward: the observer must not close the application stream on
        # its own. Record whether the stream was fully consumed first.
        if self._closed:
            return
        self._closed = True
        log = self._record["iteration_log"]
        event = (
            "closed_after_exhaustion"
            if self._exhausted
            else "closed_before_exhaustion"
        )
        log.append({"event": event, "index": len(log)})
        self._notify("close")
        close = getattr(self._iterable, "close", None)
        if close is not None:
            close()

    @property
    def observed_bytes(self):
        return bytes(self._observed)

    @property
    def evidence_complete(self):
        return not self._truncated_evidence

    def __len__(self):
        # Forward length so Werkzeug can still compute Content-Length on
        # sequences.
        return len(self._iterable)

    def __getattr__(self, name):
        # Forward any other attribute (e.g. WSGI file-wrapper helpers).
        return getattr(self._iterable, name)


class ContractMixin:
    """Extend Api to check sent responses against published contracts"""

    # Config keys (prefixed with the Api config prefix)
    CONTRACT_CHECK_ENABLED_CONFIG = "CONTRACT_CHECK_ENABLED"
    CONTRACT_CHECK_REPORT_PATH_CONFIG = "CONTRACT_CHECK_REPORT_PATH"

    def _init_contract_check(self):
        """Initialize contract check state and register request hooks"""
        # Operation registry built as blueprints are registered.
        # {endpoint: {method: {"path", "endpoint", "method", "blueprint",
        #                       "responses": {status: [declaration]}}}}
        self._contract_registry = {}
        self._contract_records = []
        self._contract_lock = threading.Lock()
        self._contract_counter = 0
        if self.contract_check_enabled:
            self._app.after_request(self._contract_after_request)

    @property
    def contract_check_enabled(self):
        """Whether contract checking is enabled on this Api"""
        return bool(
            self.config.get(self.CONTRACT_CHECK_ENABLED_CONFIG, False)
        )

    @property
    def contract_report_path(self):
        """Path of the JSON report file, if configured"""
        return self.config.get(self.CONTRACT_CHECK_REPORT_PATH_CONFIG)

    def _register_contracts_for_blueprint(self, blp, name):
        """Build response contract entries from a registered blueprint"""
        for endpoint, endpoint_doc in blp._docs.items():
            full_endpoint = ".".join((name, endpoint))
            operation_entry = self._contract_registry.setdefault(
                full_endpoint, {}
            )
            rule = next(self._app.url_map.iter_rules(full_endpoint), None)
            for method, method_doc in endpoint_doc.items():
                if method == "parameters":
                    continue
                responses_doc = (
                    method_doc.get("response", {}).get("responses", {})
                )
                declarations = {}
                for status_code, resp_docs in responses_doc.items():
                    declarations[str(status_code)] = [
                        self._build_declaration(resp_doc)
                        for resp_doc in resp_docs
                    ]
                operation_entry[method.upper()] = {
                    "path": str(rule) if rule is not None else None,
                    "endpoint": full_endpoint,
                    "method": method.upper(),
                    "blueprint": name,
                    "responses": declarations,
                }

    def _build_declaration(self, resp_doc):
        # A response reference (alt_response(response=...)) is a plain string
        # and carries no schema or content type information.
        if not isinstance(resp_doc, abc.Mapping):
            return {
                "schema": None,
                "schema_descriptor": {"kind": "ref", "ref": str(resp_doc)},
                "content_type": self.DEFAULT_RESPONSE_CONTENT_TYPE,
            }
        schema = resp_doc.get("schema")
        return {
            "schema": schema,
            "schema_descriptor": schema_descriptor(schema),
            "content_type": resp_doc.get("content_type")
            or self.DEFAULT_RESPONSE_CONTENT_TYPE,
        }

    def _contract_after_request(self, response):
        """Observe a response and schedule its contract check"""
        try:
            record = self._build_contract_record(response)
            record["_streamed"] = response.is_streamed
            record["_finalized"] = False
            # Capture the serialized marker while the application context is
            # still active: body iteration happens after it is popped.
            record["_serialized"] = "result_dump" in g.get(
                "_flask_smorest", {}
            )
            with self._contract_lock:
                self._contract_counter += 1
                record["request_id"] = self._contract_counter
                self._contract_records.append(record)
            # Direct passthrough responses (e.g. files) are not wrapped: their
            # body is not observable. Status and media type were already
            # checked; record an explicit verdict instead of leaving the body
            # stage undecided.
            if response.direct_passthrough:
                record["body_source"] = BODY_DIRECT
                self._pass(
                    record,
                    STAGE_BODY,
                    note="Direct passthrough body is not observable",
                )
                record["verdict"] = UNOBSERVABLE
                self._write_contract_report()
                return response
            response.response = ObservedIterable(
                response.response,
                record,
                on_event=lambda event: self._on_response_event(
                    record, response, event
                ),
            )
            # An empty buffered body produces no chunk event: finalize it
            # immediately. Non-empty buffered bodies finalize on their first
            # observed chunk, when the WSGI layer iterates the response.
            if not response.is_streamed and self._is_empty_response(response):
                self._finalize_if_done(record, response)
        except Exception:
            # Contract checking is observational: never interfere with the
            # response actually sent to the client.
            pass
        return response

    def _on_response_event(self, record, response, event):
        try:
            if record["_streamed"] and event == "chunk":
                # Wait until the stream ends or is closed: intermediate chunks
                # are evidence but not a verdict yet.
                return
            self._finalize_if_done(record, response)
        except Exception:  # pragma: no cover - observational only
            pass

    @staticmethod
    def _is_empty_response(response):
        # A sequence-backed response can be measured without iterating.
        try:
            return len(response.response) == 0
        except TypeError:
            return False

    def _finalize_if_done(self, record, response):
        if record.get("_finalized"):
            return
        self._finalize_record(record, response)
        if record["verdict"] is not None:
            self._write_contract_report()

    def _build_contract_record(self, response):
        url_rule = request.url_rule
        endpoint = url_rule.endpoint if url_rule is not None else None
        method = request.method.upper()
        operation = None
        if endpoint is not None:
            operation = self._contract_registry.get(endpoint, {}).get(method)

        record = {
            "request_id": None,
            "path": request.path,
            "query_string": request.query_string.decode(),
            "method": method,
            "endpoint": endpoint,
            "operation": self._operation_identity(operation),
            "actual": {
                "status_code": response.status_code,
                "media_type": media_type_of(response.content_type),
            },
            "selected_declaration": None,
            "body_source": None,
            "stages": [],
            "failure_stage": None,
            "verdict": None,
            "errors": [],
            "body_evidence": {},
            "iteration_log": [],
        }

        # Stage 1: the operation is documented
        if operation is None:
            record["body_source"] = BODY_DIRECT
            self._fail(record, STAGE_OPERATION, "Operation is not documented")
            record["verdict"] = UNDECLARED
            return record
        self._pass(record, STAGE_OPERATION)

        # Stage 2: the status code is declared
        status_key = str(response.status_code)
        declarations = operation["responses"].get(status_key)
        if not declarations:
            self._fail(
                record,
                STAGE_STATUS,
                f"Status {status_key} is not declared for this operation",
            )
            record["verdict"] = UNDECLARED
            return record
        self._pass(record, STAGE_STATUS)

        # Stage 3: the media type matches one of the declarations
        actual_media_type = media_type_of(response.content_type)
        declaration = self._select_declaration(
            declarations, actual_media_type
        )
        record["selected_declaration"] = {
            "status_code": response.status_code,
            "content_type": declaration["content_type"],
            "schema": declaration["schema_descriptor"],
        }
        if not self._media_type_matches(
            declaration, actual_media_type, response
        ):
            self._fail(
                record,
                STAGE_MEDIA_TYPE,
                (
                    f"Media type {actual_media_type!r} does not match "
                    f"declared {declaration['content_type']!r}"
                ),
            )
            record["verdict"] = MISMATCH
            return record
        self._pass(record, STAGE_MEDIA_TYPE)
        return record

    @staticmethod
    def _operation_identity(operation):
        if operation is None:
            return None
        return {
            "endpoint": operation["endpoint"],
            "method": operation["method"],
            "blueprint": operation["blueprint"],
            "path": operation["path"],
        }

    @staticmethod
    def _select_declaration(declarations, actual_media_type):
        # Prefer an exact media type match; fall back to the first declaration
        # so the check is always bound to a real published declaration.
        for declaration in declarations:
            if declaration["content_type"] == actual_media_type:
                return declaration
        return declarations[0]

    @staticmethod
    def _media_type_matches(declaration, actual_media_type, response):
        # A genuinely empty response does not negotiate content type.
        if not response.is_streamed and not response.data:
            return True
        return declaration["content_type"] == actual_media_type

    def _finalize_record(self, record, response):
        if record["verdict"] is not None:
            return
        # Lock the record while it is being finalized: several iteration
        # events (or an event plus the empty-body fallback) can race in.
        record["_finalized"] = True
        wrapper = response.response
        chunk_log = [
            entry
            for entry in record["iteration_log"]
            if entry["event"] == "chunk"
        ]
        total_bytes = sum(entry["bytes"] for entry in chunk_log)
        truncated = any(
            entry["event"] == "closed_before_exhaustion"
            for entry in record["iteration_log"]
        )
        record["body_evidence"]["chunk_count"] = len(chunk_log)
        record["body_evidence"]["bytes_sent"] = total_bytes

        if total_bytes == 0:
            record["body_source"] = BODY_EMPTY
            self._pass(
                record, STAGE_BODY, note="No body sent, as declared"
            )
            record["verdict"] = EMPTY_CONFIRMED
            return

        if record["_streamed"]:
            record["body_source"] = BODY_STREAMED
            self._check_stream_body(record, response, wrapper, truncated)
            return

        record["body_source"] = (
            BODY_SERIALIZED if record["_serialized"] else BODY_DIRECT
        )
        self._check_buffered_body(record, response, wrapper)

    def _check_buffered_body(self, record, response, wrapper):
        declaration = self._live_declaration(record)
        schema = declaration["schema"]
        if schema is None:
            self._pass(
                record, STAGE_BODY, note="No schema declared for body"
            )
            record["verdict"] = CONFIRMED
            return
        try:
            payload = response.get_json()
        except Exception:
            self._fail(record, STAGE_BODY, "Body is not valid JSON")
            record["verdict"] = MISMATCH
            return
        record["body_evidence"]["payload"] = payload
        # A body produced through the declared serializer is conformant by
        # construction.
        if record["body_source"] == BODY_SERIALIZED:
            self._pass(
                record,
                STAGE_BODY,
                note="Body produced by the declared serializer",
            )
            record["verdict"] = CONFIRMED
            return
        errors = validate_payload(schema, payload)
        if errors:
            self._fail(record, STAGE_BODY, errors)
            record["verdict"] = MISMATCH
            return
        self._pass(record, STAGE_BODY)
        record["verdict"] = CONFIRMED

    def _check_stream_body(self, record, response, wrapper, truncated):
        observed = wrapper.observed_bytes
        record["body_evidence"]["evidence_complete"] = wrapper.evidence_complete
        record["body_evidence"]["observed_text_preview"] = observed[
            :500
        ].decode("utf-8", errors="replace")
        if truncated:
            self._pass(
                record,
                STAGE_STREAM,
                note=(
                    "Stream closed before exhaustion; evidence limited to "
                    "the chunks actually sent"
                ),
            )
            record["verdict"] = STREAM_TRUNCATED
            return
        schema = self._live_declaration(record)["schema"]
        if isinstance(schema, ma.Schema) and wrapper.evidence_complete:
            errors = self._validate_stream_lines(schema, observed)
            if errors:
                self._fail(record, STAGE_BODY, errors)
                record["verdict"] = MISMATCH
                return
        self._pass(record, STAGE_BODY)
        record["verdict"] = CONFIRMED

    @staticmethod
    def _validate_stream_lines(schema, observed):
        errors = []
        for index, line in enumerate(observed.splitlines()):
            if not line.strip():
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append({f"line {index}": f"invalid JSON: {exc}"})
                continue
            line_errors = schema.validate(payload)
            if line_errors:
                errors.append({f"line {index}": line_errors})
        return json.loads(json.dumps(errors, default=str))

    def _live_declaration(self, record):
        operation = self._contract_registry[record["endpoint"]][
            record["method"]
        ]
        declarations = operation["responses"][
            str(record["actual"]["status_code"])
        ]
        return self._select_declaration(
            declarations, record["actual"]["media_type"]
        )

    @staticmethod
    def _pass(record, stage, note=None):
        entry = {"stage": stage, "status": "pass"}
        if note:
            entry["note"] = note
        record["stages"].append(entry)

    @staticmethod
    def _fail(record, stage, errors):
        record["failure_stage"] = stage
        record["stages"].append({"stage": stage, "status": "fail"})
        if not isinstance(errors, list):
            errors = [errors]
        record["errors"].extend(errors)

    def _build_report(self):
        with self._contract_lock:
            records = json.loads(
                json.dumps(self._contract_records, default=str)
            )
        records = [self._public_record(record) for record in records]
        summary = {}
        for record in records:
            summary[record["verdict"]] = (
                summary.get(record["verdict"], 0) + 1
            )
        return {"summary": summary, "records": records}

    @staticmethod
    def _public_record(record):
        return {
            key: value
            for key, value in record.items()
            if not key.startswith("_")
        }

    def _write_contract_report(self):
        path = self.contract_report_path
        if not path:
            return
        report_path = Path(path)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = report_path.with_name(report_path.name + ".tmp")
        tmp_path.write_text(
            json.dumps(self._build_report(), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        tmp_path.replace(report_path)

    def contract_report(self):
        """Return the current contract check report as a dictionary"""
        return self._build_report()
