"""Forensic regression for stacked webargs decorators on a ticket route.

The ticket-routing view below stacks two webargs decorators which bind the
same logical routing key through two different entry channels:

* the outer ``use_args`` decorator uses a custom registered location
  (``ticket_envelope``) backed by a recording custom location loader that reads
  the gateway envelope from the ``X-Ticket-Envelope`` request header.  Because
  plain ``use_args`` injects positionally, the whole outer parsed mapping
  reaches the shared view entry as its first positional argument;
* the inner ``use_kwargs`` decorator uses the built-in ``query`` location and
  expands its schema into keyword arguments.  Its ``route_key`` field uses
  ``load_default=ROUTE_KEY``, so a request which omits the query parameter
  still reaches the view with the same routing key as the request that sent
  the value explicitly.

Every routed request is observed through an append-only timeline which records
the loader calls (original location, channel and raw input), validation-error
attribution and the exact arguments received at the common view entry.
``verify_dispatch_provenance`` cross-checks those three evidence axes instead
of trusting the final view values alone.  A negative-control test feeds the
oracle evidence produced by a final-value-only attribution double and asserts
the oracle rejects it while a plain final-value comparison accepts it.

A second, probe-free application runs the same stacked route without any
recording instrumentation; its responses and 422 error envelopes are compared
with the instrumented app and with the legacy Flask test application.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass

import marshmallow as ma
import pytest
import webtest
from flask import Flask, jsonify

from webargs import fields
from webargs.core import Parser
from webargs.core import missing as core_missing
from webargs.flaskparser import FlaskParser

from .apps.flask_app import app as legacy_flask_app

ENVELOPE_LOCATION = "ticket_envelope"
ENVELOPE_HEADER = "X-Ticket-Envelope"
ROUTE_KEY = "ROUTE-57229"

EXPLICIT_CORR = "corr-explicit"
DEFAULT_CORR = "corr-default"
INNER_FAILURE_CORR = "corr-inner-failure"
OUTER_FAILURE_CORR = "corr-outer-failure"
BAD_SHARD = "bogus"


class TicketEnvelopeSchema(ma.Schema):
    """Outer layer: the gateway ticket envelope read via the custom location."""

    class Meta:
        unknown = ma.EXCLUDE

    route_key = fields.Str(required=True)
    corr_id = fields.Str(required=True)


class TicketQuerySchema(ma.Schema):
    """Inner layer: routing key taken from the query string, with a default."""

    class Meta:
        unknown = ma.EXCLUDE

    route_key = fields.Str(load_default=ROUTE_KEY)
    shard = fields.Int()


class ProbeLog:
    """Append-only observation timeline for the instrumented route."""

    def __init__(self):
        self.events: list[dict] = []
        self.view_entries: list[dict] = []
        self._seq = 0

    def reset(self):
        self.events.clear()
        self.view_entries.clear()
        self._seq = 0

    def _add(self, kind, **payload):
        self._seq += 1
        event = {"seq": self._seq, "kind": kind, **payload}
        self.events.append(event)
        return event

    def loader_call(self, location, *, channel, raw=None, **details):
        return self._add(
            "loader_call",
            location=location,
            channel=channel,
            raw=raw,
            **details,
        )

    def loader_return(self, location, data):
        return self._add("loader_return", location=location, data=copy.deepcopy(data))

    def view_entry(self, args, kwargs):
        event = self._add(
            "view_entry",
            positional=copy.deepcopy(list(args)),
            keywords=copy.deepcopy(dict(kwargs)),
        )
        self.view_entries.append(event)
        return event

    def validation_error(self, messages, status_code):
        return self._add(
            "validation_error",
            locations=list(messages.keys()),
            messages=copy.deepcopy(messages),
            status_code=status_code,
        )

    def loader_calls(self):
        return [event for event in self.events if event["kind"] == "loader_call"]


@dataclass
class RouteHarness:
    app: Flask
    testapp: webtest.TestApp
    parser: FlaskParser
    log: ProbeLog | None = None


def envelope_headers(corr_id, *, route_key=ROUTE_KEY, **extra):
    payload = {"route_key": route_key, "corr_id": corr_id, **extra}
    return {ENVELOPE_HEADER: json.dumps(payload)}


def build_probe_harness():
    """Flask app with the stacked route and full observation instrumentation."""
    log = ProbeLog()
    parser = FlaskParser()
    # Instance-local location map: registering the custom loader must not
    # mutate the shared FlaskParser class map or the global flask parser.
    parser.__location_map__ = dict(FlaskParser.__location_map__)

    @parser.location_loader(ENVELOPE_LOCATION)
    def load_ticket_envelope(req, schema):
        raw_header = req.headers.get(ENVELOPE_HEADER)
        log.loader_call(
            ENVELOPE_LOCATION,
            channel=f"http-header:{ENVELOPE_HEADER}",
            raw=raw_header,
        )
        if raw_header is None:
            log.loader_return(ENVELOPE_LOCATION, None)
            return core_missing
        envelope = json.loads(raw_header)
        log.loader_return(ENVELOPE_LOCATION, envelope)
        return envelope

    # Spy on the built-in query loader without changing its parsing behavior.
    original_query_loader = parser.load_querystring

    def recording_query_loader(req, schema):
        log.loader_call(
            "query",
            channel="request.args",
            raw_query_string=req.query_string.decode("ascii"),
            raw_args=dict(req.args),
        )
        location_data = original_query_loader(req, schema)
        log.loader_return("query", {"loaded_keys": list(location_data)})
        return location_data

    parser.load_querystring = recording_query_loader

    def record_error(error, req, schema, *, error_status_code, error_headers):
        # core has already namespaced error.messages under the failing location
        log.validation_error(error.messages, error_status_code)
        return FlaskParser.handle_error(
            parser,
            error,
            req,
            schema,
            error_status_code=error_status_code,
            error_headers=error_headers,
        )

    parser.error_callback = record_error

    app = Flask(__name__)
    app.config["TESTING"] = True

    @app.errorhandler(422)
    def render_validation_error(err):
        return jsonify(err.data["messages"]), err.code

    @app.route("/ticket/dispatch", methods=["GET"])
    @parser.use_args(TicketEnvelopeSchema, location=ENVELOPE_LOCATION)
    @parser.use_kwargs(TicketQuerySchema, location="query")
    def dispatch_ticket(envelope, *, route_key):
        # The single common entry shared by both stacked decorator layers.
        log.view_entry((envelope,), {"route_key": route_key})
        return jsonify(
            {
                "ok": True,
                "envelope": envelope,
                "route_key": route_key,
            }
        )

    return RouteHarness(
        app=app,
        testapp=webtest.TestApp(app),
        parser=parser,
        log=log,
    )


def build_clean_harness():
    """Same stacked route and custom loader, with no probe records at all."""
    parser = FlaskParser()
    parser.__location_map__ = dict(FlaskParser.__location_map__)

    @parser.location_loader(ENVELOPE_LOCATION)
    def load_ticket_envelope(req, schema):
        raw_header = req.headers.get(ENVELOPE_HEADER)
        if raw_header is None:
            return core_missing
        return json.loads(raw_header)

    app = Flask(__name__)
    app.config["TESTING"] = True

    @app.errorhandler(422)
    def render_validation_error(err):
        return jsonify(err.data["messages"]), err.code

    @app.route("/ticket/dispatch", methods=["GET"])
    @parser.use_args(TicketEnvelopeSchema, location=ENVELOPE_LOCATION)
    @parser.use_kwargs(TicketQuerySchema, location="query")
    def dispatch_ticket(envelope, *, route_key):
        return jsonify(
            {
                "ok": True,
                "envelope": envelope,
                "route_key": route_key,
            }
        )

    return RouteHarness(app=app, testapp=webtest.TestApp(app), parser=parser)


def send_dispatch(testapp, case):
    if case == "explicit":
        return testapp.get(
            "/ticket/dispatch",
            params={"route_key": ROUTE_KEY},
            headers=envelope_headers(EXPLICIT_CORR),
        )
    if case == "default":
        return testapp.get(
            "/ticket/dispatch",
            headers=envelope_headers(DEFAULT_CORR),
        )
    if case == "inner-failure":
        return testapp.get(
            "/ticket/dispatch",
            params={"route_key": ROUTE_KEY, "shard": BAD_SHARD},
            headers=envelope_headers(INNER_FAILURE_CORR),
            expect_errors=True,
        )
    if case == "outer-failure":
        # Valid envelope JSON which omits the required outer field entirely.
        return testapp.get(
            "/ticket/dispatch",
            params={"route_key": ROUTE_KEY},
            headers={ENVELOPE_HEADER: json.dumps({"corr_id": OUTER_FAILURE_CORR})},
            expect_errors=True,
        )
    raise ValueError(f"unknown dispatch case: {case!r}")


def verify_dispatch_provenance(
    loader_calls,
    view_entries,
    *,
    corr_id,
    expected_route_key,
    explicit_query_route_key,
):
    """Assert the timeline proves where each view argument came from.

    This is the source-aware oracle shared by the route tests and by the
    negative control for final-value-only attribution doubles.
    """
    locations = [call["location"] for call in loader_calls]
    assert locations == [ENVELOPE_LOCATION, "query"], (
        "stacked decorators must call the outer custom loader first and the "
        f"inner query loader second; observed locations {locations!r}"
    )

    envelope_call, query_call = loader_calls

    assert envelope_call.get("channel", "").startswith("http-header:"), (
        "outer positional binding must be backed by the recorded custom "
        "header-location loader"
    )
    raw_envelope = envelope_call.get("raw")
    assert raw_envelope is not None, "custom loader call has no raw input record"
    envelope_input = (
        json.loads(raw_envelope) if isinstance(raw_envelope, str) else raw_envelope
    )
    assert envelope_input.get("corr_id") == corr_id, (
        "the outer request identified in the loader record must match the "
        f"request under test: {envelope_input.get('corr_id')!r} != {corr_id!r}"
    )
    assert (
        envelope_input.get("route_key") == expected_route_key
    ), "custom envelope loader raw input does not carry the expected key"

    assert (
        query_call.get("channel") == "request.args"
    ), "inner named binding must be backed by the recorded query loader"
    raw_query_args = query_call.get("raw_args")
    assert isinstance(raw_query_args, dict), "query loader call has no raw args record"
    if explicit_query_route_key is None:
        assert "route_key" not in raw_query_args, (
            "the default-path request sent no route_key query parameter; the "
            "equal value reaching the view must originate from the schema "
            "default rather than from query data"
        )
    else:
        assert (
            raw_query_args.get("route_key") == explicit_query_route_key
        ), "query loader raw input does not carry the explicit route_key"

    assert len(view_entries) == 1, (
        f"the shared view entry must run exactly once; recorded "
        f"{len(view_entries)} entries"
    )
    entry = view_entries[0]
    positional = entry.get("positional") or []
    keywords = entry.get("keywords") or {}

    assert len(positional) == 1, (
        "the outer use_args (positional injection) must pass exactly one "
        f"parsed mapping as a positional argument; got {positional!r}"
    )
    envelope_arg = positional[0]
    assert isinstance(envelope_arg, dict), (
        f"outer positional argument must be the parsed envelope mapping; "
        f"got {envelope_arg!r}"
    )
    assert envelope_arg.get("corr_id") == corr_id, (
        "the positional argument at the common view entry belongs to a "
        "different outer request than the loader record"
    )
    assert (
        envelope_arg.get("route_key") == expected_route_key
    ), "positional envelope argument has the wrong route_key"
    assert keywords.get("route_key") == expected_route_key, (
        "the inner use_kwargs (named injection) must expose route_key as a "
        "keyword argument with the expected value"
    )

    return {"envelope": envelope_arg, "route_key": keywords["route_key"]}


@pytest.fixture
def probe():
    return build_probe_harness()


@pytest.fixture
def clean():
    return build_clean_harness()


def test_explicit_request_attributes_both_arguments_to_their_locations(probe):
    response = probe.testapp.get(
        "/ticket/dispatch",
        params={"route_key": ROUTE_KEY},
        headers=envelope_headers(EXPLICIT_CORR),
    )

    assert response.status_code == 200
    assert response.json == {
        "ok": True,
        "envelope": {"route_key": ROUTE_KEY, "corr_id": EXPLICIT_CORR},
        "route_key": ROUTE_KEY,
    }

    verify_dispatch_provenance(
        probe.log.loader_calls(),
        probe.log.view_entries,
        corr_id=EXPLICIT_CORR,
        expected_route_key=ROUTE_KEY,
        explicit_query_route_key=ROUTE_KEY,
    )

    # Exactly one loader call per layer, outer-before-inner, with the view
    # entry as the final observation of the request.
    assert len(probe.log.loader_calls()) == 2
    assert [event["kind"] for event in probe.log.events[-2:]] == [
        "loader_return",
        "view_entry",
    ]
    assert probe.log.events[-1]["kind"] == "view_entry"


def test_default_path_delivers_same_value_via_schema_default(probe):
    declared_route_key = TicketQuerySchema._declared_fields["route_key"]
    assert declared_route_key.load_default == ROUTE_KEY

    response = probe.testapp.get(
        "/ticket/dispatch",
        headers=envelope_headers(DEFAULT_CORR),
    )

    assert response.status_code == 200
    assert response.json["route_key"] == ROUTE_KEY
    assert response.json["envelope"] == {
        "route_key": ROUTE_KEY,
        "corr_id": DEFAULT_CORR,
    }

    verify_dispatch_provenance(
        probe.log.loader_calls(),
        probe.log.view_entries,
        corr_id=DEFAULT_CORR,
        expected_route_key=ROUTE_KEY,
        explicit_query_route_key=None,
    )


def test_explicit_and_default_requests_converge_to_equal_view_arguments(probe):
    explicit_response = probe.testapp.get(
        "/ticket/dispatch",
        params={"route_key": ROUTE_KEY},
        headers=envelope_headers(EXPLICIT_CORR),
    )
    explicit_entry = probe.log.view_entries[-1]
    explicit_view_key = explicit_entry["keywords"]["route_key"]
    explicit_positional_key = explicit_entry["positional"][0]["route_key"]

    probe.log.reset()

    default_response = probe.testapp.get(
        "/ticket/dispatch",
        headers=envelope_headers(DEFAULT_CORR),
    )
    default_entry = probe.log.view_entries[-1]
    default_view_key = default_entry["keywords"]["route_key"]
    default_positional_key = default_entry["positional"][0]["route_key"]

    assert explicit_response.status_code == default_response.status_code == 200
    # The two requests converge on identical values at the common entry...
    assert explicit_view_key == default_view_key == ROUTE_KEY
    assert explicit_positional_key == default_positional_key == ROUTE_KEY
    assert explicit_response.json["route_key"] == default_response.json["route_key"]
    # ...but the provenance oracle still distinguishes their sources.
    verify_dispatch_provenance(
        probe.log.loader_calls(),
        probe.log.view_entries,
        corr_id=DEFAULT_CORR,
        expected_route_key=ROUTE_KEY,
        explicit_query_route_key=None,
    )


def test_inner_failure_is_attributed_to_inner_layer_and_view_never_runs(probe):
    response = probe.testapp.get(
        "/ticket/dispatch",
        params={"route_key": ROUTE_KEY, "shard": BAD_SHARD},
        headers=envelope_headers(INNER_FAILURE_CORR),
        expect_errors=True,
    )

    # Existing webargs/Flask contract: 422 with the error namespaced under the
    # location of the layer that actually failed (the inner query binding).
    assert response.status_code == 422
    assert response.json == {"query": {"shard": ["Not a valid integer."]}}

    error_events = [
        event for event in probe.log.events if event["kind"] == "validation_error"
    ]
    assert len(error_events) == 1
    assert error_events[0]["locations"] == ["query"]
    assert error_events[0]["messages"] == {"query": {"shard": ["Not a valid integer."]}}

    calls = probe.log.loader_calls()
    assert [call["location"] for call in calls] == [ENVELOPE_LOCATION, "query"]
    # The outer layer's already-parsed request is identifiable in the record.
    assert json.loads(calls[0]["raw"])["corr_id"] == INNER_FAILURE_CORR
    assert calls[1]["raw_args"] == {
        "route_key": ROUTE_KEY,
        "shard": BAD_SHARD,
    }

    # The real view must not have executed for the failed inner layer.
    assert probe.log.view_entries == []

    # Full causal timeline: outer loader and parse, inner loader, inner error.
    assert [(event["kind"], event.get("location")) for event in probe.log.events] == [
        ("loader_call", ENVELOPE_LOCATION),
        ("loader_return", ENVELOPE_LOCATION),
        ("loader_call", "query"),
        ("loader_return", "query"),
        ("validation_error", None),
    ]


def test_outer_failure_is_attributed_to_outer_layer_and_inner_skipped(probe):
    # The envelope is valid JSON but omits the required outer route_key field.
    response = send_dispatch(probe.testapp, "outer-failure")

    assert response.status_code == 422
    assert response.json == {
        ENVELOPE_LOCATION: {"route_key": ["Missing data for required field."]}
    }

    error_events = [
        event for event in probe.log.events if event["kind"] == "validation_error"
    ]
    assert len(error_events) == 1
    assert error_events[0]["locations"] == [ENVELOPE_LOCATION]

    # The outer wrapper fails while parsing, so the inner wrapper (and its
    # query loader) is never reached and the view never runs.
    assert [call["location"] for call in probe.log.loader_calls()] == [
        ENVELOPE_LOCATION
    ]
    assert probe.log.view_entries == []


class FinalValueAttributionDouble:
    """A test double that attributes sources by final value only.

    It never inspects the request slots.  For the default-path request it still
    reports the converged ``route_key`` as raw query input, because the final
    value is the only thing the double knows -- the exact misattribution the
    provenance regression must be able to detect.
    """

    def __init__(self, *, value=ROUTE_KEY, corr_id="corr-double"):
        self.value = value
        self.corr_id = corr_id

    def observations(self):
        return {
            "loader_calls": [
                {
                    "location": ENVELOPE_LOCATION,
                    "channel": f"http-header:{ENVELOPE_HEADER}",
                    "raw": json.dumps(
                        {"route_key": self.value, "corr_id": self.corr_id}
                    ),
                },
                {
                    "location": "query",
                    "channel": "request.args",
                    "raw_query_string": f"route_key={self.value}",
                    "raw_args": {"route_key": self.value},
                },
            ],
            "view_entries": [
                {
                    "positional": [{"route_key": self.value, "corr_id": self.corr_id}],
                    "keywords": {"route_key": self.value},
                }
            ],
        }


def test_provenance_oracle_detects_final_value_only_attribution_double():
    double = FinalValueAttributionDouble()
    recorded = double.observations()

    # A check which only compares final view values sees nothing wrong:
    view_entry = recorded["view_entries"][0]
    assert view_entry["keywords"]["route_key"] == ROUTE_KEY
    assert view_entry["positional"][0]["route_key"] == ROUTE_KEY

    # The source-aware oracle rejects the double's fabricated query evidence,
    # because the default-path request had no explicit route_key query param.
    with pytest.raises(AssertionError, match="schema default"):
        verify_dispatch_provenance(
            recorded["loader_calls"],
            recorded["view_entries"],
            corr_id=double.corr_id,
            expected_route_key=ROUTE_KEY,
            explicit_query_route_key=None,
        )


@pytest.mark.parametrize(
    "case", ["explicit", "default", "inner-failure", "outer-failure"]
)
def test_probe_records_are_transparent_to_route_responses(probe, clean, case):
    probed_response = send_dispatch(probe.testapp, case)
    clean_response = send_dispatch(clean.testapp, case)

    assert probed_response.status_code == clean_response.status_code
    assert probed_response.json == clean_response.json


def test_clean_route_contract_matches_legacy_flask_routes(clean):
    legacy_testapp = webtest.TestApp(legacy_flask_app)

    legacy_error = legacy_testapp.get("/echo_use_args?name=ab", expect_errors=True)
    assert legacy_error.status_code == 422
    assert legacy_error.json == {"query": {"name": ["Shorter than minimum length 3."]}}

    our_error = send_dispatch(clean.testapp, "inner-failure")
    assert our_error.status_code == legacy_error.status_code == 422
    # Same existing error handling convention: one location-namespaced key,
    # each value a list of validation message strings.
    assert list(our_error.json) == ["query"]
    assert our_error.json == {"query": {"shard": ["Not a valid integer."]}}
    for messages in our_error.json["query"].values():
        assert all(isinstance(message, str) for message in messages)

    legacy_ok = legacy_testapp.get("/echo_use_kwargs?name=Fred")
    assert legacy_ok.status_code == 200
    assert legacy_ok.json == {"name": "Fred"}

    our_default_ok = send_dispatch(clean.testapp, "default")
    assert our_default_ok.status_code == 200
    assert our_default_ok.json == {
        "ok": True,
        "envelope": {"route_key": ROUTE_KEY, "corr_id": DEFAULT_CORR},
        "route_key": ROUTE_KEY,
    }


def test_custom_location_loader_contract_on_base_parser():
    parser = Parser()
    parser.__location_map__ = dict(Parser.__location_map__)
    calls = []

    class FakeTicketRequest:
        ticket = {"route_key": ROUTE_KEY, "corr_id": "core-corr"}

    @parser.location_loader("ticket_core")
    def load_ticket_core(req, schema):
        calls.append((req, schema))
        return req.ticket

    request = FakeTicketRequest()
    result = parser.parse(TicketEnvelopeSchema, request, location="ticket_core")

    assert result == {"route_key": ROUTE_KEY, "corr_id": "core-corr"}
    assert len(calls) == 1
    recorded_req, recorded_schema = calls[0]
    assert recorded_req is request
    assert isinstance(recorded_schema, TicketEnvelopeSchema)

    with pytest.raises(ValueError, match="Invalid location argument"):
        parser.parse(TicketEnvelopeSchema, request, location="not-a-real-location")
