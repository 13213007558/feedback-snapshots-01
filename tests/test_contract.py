"""Test response contract checking"""

import io
import json
from pathlib import Path

import pytest

from flask import Flask, Response, send_file

import marshmallow as ma

from flask_smorest import Api, Blueprint
from flask_smorest.contract import (
    CONFIRMED,
    EMPTY_CONFIRMED,
    MISMATCH,
    STREAM_TRUNCATED,
    UNDECLARED,
    UNOBSERVABLE,
    ObservedIterable,
)

from .conftest import AppConfig


class ContractConfig(AppConfig):
    CONTRACT_CHECK_ENABLED = True
    CONTRACT_CHECK_REPORT_PATH = None


class OrderSchema(ma.Schema):
    order_id = ma.fields.Int(required=True)
    label = ma.fields.String(required=True)


def make_order(order_id, label):
    return {"order_id": order_id, "label": label}


def build_app(tmp_path, *, report=True):
    app = Flask(__name__)
    app.config.from_object(ContractConfig)
    if report:
        app.config["CONTRACT_CHECK_REPORT_PATH"] = str(
            tmp_path / "contract_report.json"
        )

    api = Api(app)

    # Two blueprints use the very same OrderSchema class. Contract checks must
    # still resolve each operation independently through its endpoint.
    blp_a = Blueprint("orders_a", "orders_a", url_prefix="/orders-a")
    blp_b = Blueprint("orders_b", "orders_b", url_prefix="/orders-b")

    stream_events = []

    def order_stream(count, *, bad=False):
        def generate():
            try:
                for idx in range(count):
                    stream_events.append(("yield", idx))
                    payload = make_order(idx, f"order-{idx}")
                    if bad and idx == 1:
                        payload = {"unexpected": True}
                    yield (json.dumps(payload) + "\n").encode()
            finally:
                stream_events.append(("generator-closed",))

        return generate

    @blp_a.route("/serialized")
    @blp_a.response(200, OrderSchema)
    def serialized():
        return make_order(1, "first")

    @blp_a.route("/direct-valid")
    @blp_a.response(200, OrderSchema)
    def direct_valid():
        return Response(
            json.dumps(make_order(2, "direct")),
            mimetype="application/json",
        )

    @blp_a.route("/direct-broken")
    @blp_a.response(200, OrderSchema)
    def direct_broken():
        # Status and media type are correct; the body violates the schema.
        return Response(
            json.dumps({"label": 123}),
            mimetype="application/json",
        )

    @blp_a.route("/empty")
    @blp_a.response(204)
    def empty():
        return Response(status=204)

    @blp_a.route("/stream/<int:count>")
    @blp_a.response(200, OrderSchema, content_type="application/x-ndjson")
    def stream(count):
        return Response(
            order_stream(count)(), mimetype="application/x-ndjson"
        )

    @blp_a.route("/bad-stream/<int:count>")
    @blp_a.response(200, OrderSchema, content_type="application/x-ndjson")
    def bad_stream(count):
        return Response(
            order_stream(count, bad=True)(),
            mimetype="application/x-ndjson",
        )

    @blp_b.route("/serialized")
    @blp_b.response(200, OrderSchema)
    def serialized_b():
        return make_order(3, "other-blueprint")

    @blp_b.route("/stream/<int:count>")
    @blp_b.response(200, OrderSchema, content_type="application/x-ndjson")
    def stream_b(count):
        return Response(
            order_stream(count)(), mimetype="application/x-ndjson"
        )

    api.register_blueprint(blp_a)
    api.register_blueprint(blp_b)
    return app, api, stream_events


@pytest.fixture
def setup(tmp_path):
    app, api, stream_events = build_app(tmp_path)
    return app, api, stream_events, Path(
        app.config["CONTRACT_CHECK_REPORT_PATH"]
    )


class TestContractCheck:
    """Test opt-in response contract checking"""

    def test_disabled_by_default(self, tmp_path):
        app = Flask(__name__)
        app.config.from_object(AppConfig)
        api = Api(app)
        assert api.contract_check_enabled is False
        assert api.contract_report() == {"summary": {}, "records": []}

    def test_serialized_response_confirmed(self, setup):
        app, api, _, report_path = setup
        client = app.test_client()

        resp = client.get("/orders-a/serialized")

        assert resp.status_code == 200
        assert resp.json == make_order(1, "first")
        report = api.contract_report()
        record = report["records"][-1]
        assert record["verdict"] == CONFIRMED
        assert record["body_source"] == "serialized"
        assert record["failure_stage"] is None
        assert record["operation"] == {
            "endpoint": "orders_a.serialized",
            "method": "GET",
            "blueprint": "orders_a",
            "path": "/orders-a/serialized",
        }
        assert record["selected_declaration"]["schema"]["class"] == (
            "OrderSchema"
        )
        assert record["actual"]["media_type"] == "application/json"
        assert record["body_evidence"]["payload"] == make_order(1, "first")
        # The report is persisted on disk with the same content.
        on_disk = json.loads(report_path.read_text())
        assert on_disk == report

    def test_direct_response_validated_against_contract(self, setup):
        app, api, _, _ = setup
        client = app.test_client()

        good = client.get("/orders-a/direct-valid")
        assert good.json == make_order(2, "direct")
        good_record = api.contract_report()["records"][-1]
        assert good_record["verdict"] == CONFIRMED
        assert good_record["body_source"] == "direct_response"

        bad = client.get("/orders-a/direct-broken")
        # Flask still sends the response untouched.
        assert bad.status_code == 200
        assert bad.content_type.startswith("application/json")
        assert bad.json == {"label": 123}
        bad_record = api.contract_report()["records"][-1]
        assert bad_record["verdict"] == MISMATCH
        assert bad_record["failure_stage"] == "body"
        assert bad_record["operation"]["endpoint"] == "orders_a.direct_broken"
        assert bad_record["body_evidence"]["payload"] == {"label": 123}
        assert bad_record["errors"]

    def test_legitimate_empty_response(self, setup):
        app, api, _, report_path = setup
        client = app.test_client()

        resp = client.get("/orders-a/empty")

        assert resp.status_code == 204
        assert resp.data == b""
        record = api.contract_report()["records"][-1]
        assert record["verdict"] == EMPTY_CONFIRMED
        assert record["body_source"] == "empty"
        assert record["body_evidence"]["bytes_sent"] == 0
        assert record["selected_declaration"]["status_code"] == 204
        on_disk = json.loads(report_path.read_text())
        assert on_disk["records"][-1]["verdict"] == EMPTY_CONFIRMED

    def test_stream_consumed_fully(self, setup):
        app, api, stream_events, report_path = setup
        client = app.test_client()

        resp = client.get("/orders-a/stream/3", buffered=False)
        assert resp.is_streamed
        chunks = list(resp.iter_encoded())
        resp.close()

        assert len(chunks) == 3
        decoded = [json.loads(chunk) for chunk in chunks]
        assert decoded == [
            make_order(0, "order-0"),
            make_order(1, "order-1"),
            make_order(2, "order-2"),
        ]
        record = api.contract_report()["records"][-1]
        assert record["verdict"] == CONFIRMED
        assert record["body_source"] == "streamed"
        assert record["body_evidence"]["chunk_count"] == 3
        assert record["failure_stage"] is None
        # The underlying generator ran to completion and was closed once.
        assert stream_events[-1] == ("generator-closed",)
        assert [e["event"] for e in record["iteration_log"]] == [
            "chunk",
            "chunk",
            "chunk",
            "closed_after_exhaustion",
        ]
        on_disk = json.loads(report_path.read_text())
        assert on_disk["records"][-1]["verdict"] == CONFIRMED

    def test_stream_abandoned_after_first_chunk(self, setup):
        app, api, stream_events, report_path = setup
        client = app.test_client()

        resp = client.get("/orders-b/stream/4", buffered=False)
        iterator = resp.iter_encoded()
        first = next(iterator)
        assert json.loads(first) == make_order(0, "order-0")
        # The client gives up after the first chunk.
        resp.close()

        record = api.contract_report()["records"][-1]
        assert record["verdict"] == STREAM_TRUNCATED
        assert record["failure_stage"] is None
        assert record["body_source"] == "streamed"
        assert record["body_evidence"]["chunk_count"] == 1
        assert record["body_evidence"]["bytes_sent"] == len(first)
        assert [e["event"] for e in record["iteration_log"]] == [
            "chunk",
            "closed_before_exhaustion",
        ]
        # Evidence is limited to the chunk that was actually sent.
        preview = record["body_evidence"]["observed_text_preview"]
        assert json.loads(preview.strip()) == make_order(0, "order-0")
        assert "order-1" not in preview
        # The observer did not iterate on its own: only chunk 0 was produced.
        yielded = [event for event in stream_events if event[0] == "yield"]
        assert yielded == [("yield", 0)]
        # Flask still owns generator lifecycle: it was closed exactly once.
        assert stream_events.count(("generator-closed",)) == 1
        on_disk = json.loads(report_path.read_text())
        assert on_disk["records"][-1]["verdict"] == STREAM_TRUNCATED

    def test_bad_stream_fully_read_is_a_body_mismatch(self, setup):
        app, api, stream_events, report_path = setup
        client = app.test_client()

        resp = client.get("/orders-a/bad-stream/3", buffered=False)
        chunks = list(resp.iter_encoded())
        resp.close()

        # Flask sends every chunk untouched, including the non-conformant one.
        assert len(chunks) == 3
        assert json.loads(chunks[1]) == {"unexpected": True}
        record = api.contract_report()["records"][-1]
        assert record["verdict"] == MISMATCH
        assert record["failure_stage"] == "body"
        assert record["actual"]["status_code"] == 200
        assert record["actual"]["media_type"] == "application/x-ndjson"
        assert record["body_source"] == "streamed"
        assert record["errors"]
        on_disk = json.loads(report_path.read_text())
        assert on_disk["records"][-1]["verdict"] == MISMATCH
        assert on_disk["records"][-1]["failure_stage"] == "body"

    def test_shared_schema_keeps_distinct_operations(self, setup):
        app, api, _, _ = setup
        client = app.test_client()

        client.get("/orders-a/serialized")
        client.get("/orders-b/serialized")

        records = api.contract_report()["records"]
        endpoints = [record["operation"]["endpoint"] for record in records[-2:]]
        assert endpoints == ["orders_a.serialized", "orders_b.serialized_b"]
        for record in records[-2:]:
            assert record["verdict"] == CONFIRMED
            assert record["selected_declaration"]["schema"]["class"] == (
                "OrderSchema"
            )

    def test_undeclared_status_is_reported(self, setup):
        app, api, _, _ = setup
        client = app.test_client()

        # Flask error handler returns 404 which is not documented here.
        resp = client.get("/orders-a/missing-path")
        assert resp.status_code == 404
        record = api.contract_report()["records"][-1]
        assert record["verdict"] == UNDECLARED
        assert record["failure_stage"] == "operation"

    def test_report_summary_and_traceability(self, setup):
        app, api, _, report_path = setup
        client = app.test_client()

        client.get("/orders-a/serialized")
        client.get("/orders-a/direct-broken")
        client.get("/orders-a/empty")
        stream = client.get("/orders-a/stream/2", buffered=False)
        next(stream.iter_encoded())
        stream.close()

        report = api.contract_report()
        assert report["summary"] == {
            CONFIRMED: 1,
            MISMATCH: 1,
            EMPTY_CONFIRMED: 1,
            STREAM_TRUNCATED: 1,
        }
        # Every report record can be traced back to an operation and stage.
        for record in report["records"]:
            assert record["request_id"] is not None
            assert record["path"]
            assert record["actual"]["status_code"]
            assert record["stages"]
        failed = next(
            record
            for record in report["records"]
            if record["verdict"] == MISMATCH
        )
        assert failed["failure_stage"] == "body"
        on_disk = json.loads(report_path.read_text())
        assert on_disk["summary"] == report["summary"]

    def test_observer_does_not_consume_iterable_on_construction(self):
        events = []

        def generate():
            for idx in range(2):
                events.append(idx)
                yield f"chunk-{idx}".encode()

        record = {"iteration_log": []}
        wrapped = ObservedIterable(generate(), record)
        # Construction and wrapping must not pull any item.
        assert events == []
        iterator = iter(wrapped)
        assert next(iterator) == b"chunk-0"
        assert events == [0]
        # Length is only forwarded for sequence-backed responses.
        sequence = ObservedIterable([b"a", b"bb"], record)
        assert len(sequence) == 2

    def test_empty_generator_stream_is_empty_confirmed(self, tmp_path):
        app = Flask(__name__)
        app.config.from_object(ContractConfig)
        app.config["CONTRACT_CHECK_REPORT_PATH"] = str(
            tmp_path / "empty_stream_report.json"
        )
        api = Api(app)
        blp = Blueprint("empty_stream_blp", "empty_stream_blp")

        @blp.route("/empty-stream")
        @blp.response(200, content_type="application/x-ndjson")
        def empty_stream():
            def generate():
                return
                yield  # pragma: no cover

            return Response(generate(), mimetype="application/x-ndjson")

        api.register_blueprint(blp)
        resp = app.test_client().get("/empty-stream", buffered=False)
        assert list(resp.iter_encoded()) == []
        resp.close()

        record = api.contract_report()["records"][-1]
        assert record["verdict"] == EMPTY_CONFIRMED
        assert record["body_source"] == "empty"
        assert record["body_evidence"]["bytes_sent"] == 0

    def test_direct_passthrough_is_not_wrapped(self, tmp_path):
        app = Flask(__name__)
        app.config.from_object(ContractConfig)
        app.config["CONTRACT_CHECK_REPORT_PATH"] = str(
            tmp_path / "passthrough_report.json"
        )
        api = Api(app)
        blp = Blueprint("files", "files", url_prefix="/files")

        @blp.route("/download")
        @blp.response(200, content_type="application/octet-stream")
        def download():
            return send_file(
                io.BytesIO(b"binary"), mimetype="application/octet-stream"
            )

        api.register_blueprint(blp)
        resp = app.test_client().get("/files/download")

        assert resp.data == b"binary"
        record = api.contract_report()["records"][-1]
        assert record["verdict"] == UNOBSERVABLE
        assert record["failure_stage"] is None
        assert record["actual"]["media_type"] == "application/octet-stream"
        assert record["iteration_log"] == []

    def test_sending_is_unchanged_when_checking_enabled(self, setup):
        app, _, _, _ = setup
        client = app.test_client()

        resp = client.get("/orders-a/serialized")
        assert resp.headers["Content-Type"].startswith("application/json")
        assert resp.json == make_order(1, "first")
        stream = client.get("/orders-a/stream/2", buffered=False)
        assert stream.headers["Content-Type"].startswith(
            "application/x-ndjson"
        )
        chunks = list(stream.iter_encoded())
        stream.close()
        assert len(chunks) == 2
