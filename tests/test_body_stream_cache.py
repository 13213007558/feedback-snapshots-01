"""Regression tests for the single-consumption request body handoff.

A request body stream has exactly one consumption opportunity. The scenario
fixed here uses countable in-memory streams and exercises, for the synchronous
side:

* the shared ``core.Parser`` body pipeline with a plain stream request,
* the real :class:`webargs.flaskparser.FlaskParser` integration with a real
  ``flask.Request`` (both with the countable stream injected directly and
  behind Werkzeug's WSGI input wrapper),
* the shared asynchronous pipeline through a ``core.Parser`` subclass driven
  by ``asyncio.run`` (the same machinery the aiohttp adapter uses; the real
  aiohttp adapter is covered in ``test_body_stream_aiohttp.py``).

For every integration the matrix is:

* a stream that stops on its second read call (a truncated / partial body),
* a stream that runs to EOF (a complete, usable body),
* the error digest requested through the error-handler handoff, and
* ordinary reuse of the cached outcome, which must never touch the stream
  again.

The assertions cross-check the actual underlying read calls (count and chunk
sizes), the structured digest (partial bytes, hashes and counts) and the
results of later parse calls.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
from typing import Any

import flask
import pytest
from marshmallow import Schema, ValidationError, fields
from werkzeug.exceptions import HTTPException

from webargs import core
from webargs.flaskparser import FlaskParser

PAYLOAD = json.dumps({"name": "Ada"}).encode("utf-8")  # 15 bytes
CHUNK_SIZE = 8
FIRST_CHUNK = PAYLOAD[:CHUNK_SIZE]  # b'{"name":'
SECOND_CHUNK = PAYLOAD[CHUNK_SIZE:]  # b' "Ada"}' (7 bytes)


class CountingSyncStream:
    """In-memory binary stream that records every underlying ``read`` call.

    ``fail_on_call`` (1-based) makes the given read call raise, modelling a
    connection dropping while the second chunk is being fetched.
    """

    def __init__(self, data: bytes, *, fail_on_call: int | None = None) -> None:
        self._data = data
        self._view = memoryview(data)
        self._pos = 0
        self.read_calls = 0
        self.requested_sizes: list[int] = []
        self.returned_lengths: list[int] = []
        self.fail_on_call = fail_on_call

    def read(self, size: int = -1) -> bytes:
        self.read_calls += 1
        self.requested_sizes.append(size)
        if self.fail_on_call is not None and self.read_calls == self.fail_on_call:
            raise ConnectionError("connection closed before the body completed")
        if size is None or size < 0:
            chunk = self._view[self._pos :]
            self._pos = len(self._data)
        else:
            chunk = self._view[self._pos : self._pos + size]
            self._pos += len(chunk)
        out = bytes(chunk)
        self.returned_lengths.append(len(out))
        return out


class CountingAsyncStream:
    """Async counterpart of :class:`CountingSyncStream`."""

    def __init__(self, data: bytes, *, fail_on_call: int | None = None) -> None:
        self._data = data
        self._view = memoryview(data)
        self._pos = 0
        self.read_calls = 0
        self.requested_sizes: list[int] = []
        self.returned_lengths: list[int] = []
        self.fail_on_call = fail_on_call

    async def read(self, size: int = -1) -> bytes:
        self.read_calls += 1
        self.requested_sizes.append(size)
        if self.fail_on_call is not None and self.read_calls == self.fail_on_call:
            raise ConnectionError("connection closed before the body completed")
        if size is None or size < 0:
            chunk = self._view[self._pos :]
            self._pos = len(self._data)
        else:
            chunk = self._view[self._pos : self._pos + size]
            self._pos += len(chunk)
        out = bytes(chunk)
        self.returned_lengths.append(len(out))
        return out


class StreamRequest:
    """Minimal request object carrying the one-shot body stream."""

    def __init__(self, stream: Any) -> None:
        self.stream = stream


class CoreStreamParser(core.Parser):
    BODY_CHUNK_SIZE = CHUNK_SIZE

    def _get_request_body_stream(self, req: StreamRequest) -> Any:
        return req.stream


class AsyncCoreStreamParser(core.Parser):
    BODY_CHUNK_SIZE = CHUNK_SIZE

    async def _get_async_request_body_stream(self, req: StreamRequest) -> Any:
        return req.stream

    async def load_json(self, req: StreamRequest, schema: Schema) -> Any:
        return await self._load_json_async(req, schema)


class CountingFlaskParser(FlaskParser):
    BODY_CHUNK_SIZE = CHUNK_SIZE


class DigestSummary(Exception):
    """Raised by a custom error handler to carry the approved digest out."""

    def __init__(
        self,
        *,
        digest: dict[str, Any],
        partial_body: bytes,
        read_calls: int,
    ) -> None:
        super().__init__("body digest requested")
        self.digest = digest
        self.partial_body = partial_body
        self.read_calls = read_calls


@pytest.fixture
def name_schema() -> Schema:
    return Schema.from_dict({"name": fields.Str(required=True)})()


@pytest.fixture
def optional_name_schema() -> Schema:
    return Schema.from_dict({"name": fields.Str()})()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _run_async(coro: Any) -> Any:
    return asyncio.run(coro)


def _wsgi_environ(
    stream: Any,
    *,
    content_type: str = "application/json",
    content_length: int | None = None,
) -> dict[str, Any]:
    environ: dict[str, Any] = {
        "REQUEST_METHOD": "POST",
        "PATH_INFO": "/echo_json",
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "80",
        "wsgi.version": (1, 0),
        "wsgi.url_scheme": "http",
        "wsgi.input": stream,
        "wsgi.errors": io.StringIO(),
        "CONTENT_TYPE": content_type,
    }
    if content_length is not None:
        environ["CONTENT_LENGTH"] = str(content_length)
    return environ


def _assert_partial_digest(error: ValidationError, stream: CountingSyncStream) -> None:
    """Shared checks for the interrupted (second-chunk failure) scenario."""
    assert set(error.messages) == {"json"}
    message = error.messages["json"][0]
    assert "could not be read to completion" in message
    assert (
        "1 chunk(s) / 8 byte(s) recovered across 2 underlying read call(s)" in message
    )

    body_error = error.body_read_error
    assert isinstance(body_error, core.BodyReadError)
    assert body_error.complete is False
    assert body_error.partial_body == FIRST_CHUNK
    assert body_error.data_chunks == 1
    assert body_error.read_calls == 2
    assert body_error.digest.complete is False
    assert body_error.digest.length == len(FIRST_CHUNK)
    assert body_error.digest.sha256 == _sha256(FIRST_CHUNK)
    assert body_error.digest.to_dict()["sha256"] == _sha256(FIRST_CHUNK)

    # exactly the first chunk was returned; the second read is the failed one
    assert stream.read_calls == 2
    assert stream.returned_lengths == [CHUNK_SIZE]
    assert stream.requested_sizes == [CHUNK_SIZE, CHUNK_SIZE]


# ---------------------------------------------------------------------------
# Shared synchronous core pipeline
# ---------------------------------------------------------------------------


def test_core_sync_partial_read_raises_diagnostic_digest(name_schema):
    parser = CoreStreamParser()
    stream = CountingSyncStream(PAYLOAD, fail_on_call=2)
    req = StreamRequest(stream)

    with pytest.raises(ValidationError) as exc_info:
        parser.parse(name_schema, req, location="json")

    _assert_partial_digest(exc_info.value, stream)

    state = parser.get_body_state(req)
    assert isinstance(state, core.BodyReadState)
    assert state.complete is False
    assert state.body is None
    assert state.error is exc_info.value.body_read_error

    # Every later call re-distinguishes the partial body from the cache and
    # performs no further underlying reads.
    for _ in range(2):
        with pytest.raises(ValidationError) as repeat:
            parser.parse(name_schema, req, location="json")
        assert repeat.value.body_read_error.partial_body == FIRST_CHUNK
        assert repeat.value.body_read_error.read_calls == 2
    assert stream.read_calls == 2


def test_core_sync_complete_body_parsed_once_and_reused(name_schema):
    parser = CoreStreamParser()
    stream = CountingSyncStream(PAYLOAD)
    req = StreamRequest(stream)

    result = parser.parse(name_schema, req, location="json")
    assert result == {"name": "Ada"}

    # two data chunks (8 + 7 bytes) plus the terminating empty EOF read
    assert stream.read_calls == 3
    assert stream.returned_lengths == [CHUNK_SIZE, len(SECOND_CHUNK), 0]

    state = parser.get_body_state(req)
    assert state.complete is True
    assert state.body == PAYLOAD
    assert state.error is None
    assert state.digest.complete is True
    assert state.digest.sha256 == _sha256(PAYLOAD)
    assert state.read_calls == 3

    reads_after_first = stream.read_calls
    assert parser.parse(name_schema, req, location="json") == result
    assert stream.read_calls == reads_after_first
    assert stream.returned_lengths == [CHUNK_SIZE, len(SECOND_CHUNK), 0]


def test_core_sync_error_handler_receives_approved_digest(name_schema):
    parser = CoreStreamParser()

    @parser.error_handler
    def handle_digest(error, req, schema, *, error_status_code, error_headers):
        raise DigestSummary(
            digest=error.body_digest.to_dict(),
            partial_body=error.body_read_error.partial_body,
            read_calls=error.body_read_error.read_calls,
        )

    stream = CountingSyncStream(PAYLOAD, fail_on_call=2)
    req = StreamRequest(stream)

    with pytest.raises(DigestSummary) as exc_info:
        parser.parse(name_schema, req, location="json")

    summary = exc_info.value
    assert summary.partial_body == FIRST_CHUNK
    assert summary.read_calls == 2
    assert summary.digest["complete"] is False
    assert summary.digest["length"] == CHUNK_SIZE
    assert summary.digest["sha256"] == _sha256(FIRST_CHUNK)
    assert stream.read_calls == 2


def test_core_sync_empty_body_is_complete_and_missing(optional_name_schema):
    parser = CoreStreamParser()
    stream = CountingSyncStream(b"")
    req = StreamRequest(stream)

    assert parser.parse(optional_name_schema, req, location="json") == {}
    assert stream.read_calls == 1  # a single EOF read, no retries
    state = parser.get_body_state(req)
    assert state.complete is True
    assert state.body == b""


def test_core_sync_cache_isolated_between_requests(name_schema):
    parser = CoreStreamParser()
    first_stream = CountingSyncStream(PAYLOAD)
    second_payload = json.dumps({"name": "Grace"}).encode()
    second_stream = CountingSyncStream(second_payload)
    first_req = StreamRequest(first_stream)
    second_req = StreamRequest(second_stream)

    assert parser.parse(name_schema, first_req, location="json") == {"name": "Ada"}
    assert parser.parse(name_schema, second_req, location="json") == {"name": "Grace"}
    assert parser.parse(name_schema, first_req, location="json") == {"name": "Ada"}
    assert parser.parse(name_schema, second_req, location="json") == {"name": "Grace"}

    expected_first_reads = (len(PAYLOAD) + CHUNK_SIZE - 1) // CHUNK_SIZE + 1
    expected_second_reads = (len(second_payload) + CHUNK_SIZE - 1) // CHUNK_SIZE + 1
    assert first_stream.read_calls == expected_first_reads == 3
    assert second_stream.read_calls == expected_second_reads == 4
    assert parser.get_body_state(first_req).body == PAYLOAD
    assert parser.get_body_state(second_req).body == second_payload


# ---------------------------------------------------------------------------
# Shared asynchronous core pipeline (used by the aiohttp adapter)
# ---------------------------------------------------------------------------


def test_core_async_partial_read_raises_diagnostic_digest(name_schema):
    parser = AsyncCoreStreamParser()
    stream = CountingAsyncStream(PAYLOAD, fail_on_call=2)
    req = StreamRequest(stream)

    with pytest.raises(ValidationError) as exc_info:
        _run_async(parser.async_parse(name_schema, req, location="json"))

    error = exc_info.value
    assert set(error.messages) == {"json"}
    assert "2 underlying read call(s)" in error.messages["json"][0]
    assert error.body_read_error.partial_body == FIRST_CHUNK
    assert error.body_read_error.read_calls == 2
    assert stream.read_calls == 2

    for _ in range(2):
        with pytest.raises(ValidationError):
            _run_async(parser.async_parse(name_schema, req, location="json"))
    assert stream.read_calls == 2
    assert parser.get_body_state(req).complete is False


def test_core_async_complete_body_parsed_once_and_reused(name_schema):
    parser = AsyncCoreStreamParser()
    stream = CountingAsyncStream(PAYLOAD)
    req = StreamRequest(stream)

    result = _run_async(parser.async_parse(name_schema, req, location="json"))
    assert result == {"name": "Ada"}
    assert stream.read_calls == 3
    assert stream.returned_lengths == [CHUNK_SIZE, len(SECOND_CHUNK), 0]

    assert _run_async(parser.async_parse(name_schema, req, location="json")) == result
    assert stream.read_calls == 3
    state = parser.get_body_state(req)
    assert state.complete is True
    assert state.body == PAYLOAD


def test_core_async_error_handler_receives_digest(name_schema):
    parser = AsyncCoreStreamParser()

    @parser.error_handler
    async def handle_digest(error, req, schema, *, error_status_code, error_headers):
        raise DigestSummary(
            digest=error.body_digest.to_dict(),
            partial_body=error.body_read_error.partial_body,
            read_calls=error.body_read_error.read_calls,
        )

    stream = CountingAsyncStream(PAYLOAD, fail_on_call=2)
    req = StreamRequest(stream)

    with pytest.raises(DigestSummary) as exc_info:
        _run_async(parser.async_parse(name_schema, req, location="json"))
    assert exc_info.value.partial_body == FIRST_CHUNK
    assert exc_info.value.digest["sha256"] == _sha256(FIRST_CHUNK)
    assert stream.read_calls == 2


# ---------------------------------------------------------------------------
# Real Flask adapter integration (synchronous)
# ---------------------------------------------------------------------------


def test_flask_partial_read_through_injected_stream_returns_422_digest(name_schema):
    parser = CountingFlaskParser()
    stream = CountingSyncStream(PAYLOAD, fail_on_call=2)
    req = flask.Request(_wsgi_environ(stream, content_length=len(PAYLOAD)))
    # Inject the countable memory stream directly at the body boundary.
    req.stream = stream

    with pytest.raises(HTTPException) as exc_info:
        parser.parse(name_schema, req, location="json")

    assert exc_info.value.code == 422
    data = exc_info.value.data
    assert data["messages"]["json"][0] == (
        "Request body could not be read to completion: "
        "1 chunk(s) / 8 byte(s) recovered across 2 underlying read call(s); "
        "the partial body is not a usable request payload."
    )
    raised_error = exc_info.value.exc
    assert isinstance(raised_error, ValidationError)
    assert raised_error.body_read_error.partial_body == FIRST_CHUNK
    assert raised_error.body_digest.sha256 == _sha256(FIRST_CHUNK)
    assert data["messages"]["json"][0] == raised_error.messages["json"][0]

    state = parser.get_body_state(req)
    assert state.complete is False
    assert state.error is raised_error.body_read_error

    # The default Flask handler aborts on every later call; the stream is never
    # read again and the same digest is replayed.
    with pytest.raises(HTTPException) as repeat:
        parser.parse(name_schema, req, location="json")
    assert repeat.value.exc.body_read_error.partial_body == FIRST_CHUNK
    assert stream.read_calls == 2


def test_flask_complete_body_through_injected_stream_is_cached(name_schema):
    parser = CountingFlaskParser()
    stream = CountingSyncStream(PAYLOAD)
    req = flask.Request(_wsgi_environ(stream, content_length=len(PAYLOAD)))
    req.stream = stream

    assert parser.parse(name_schema, req, location="json") == {"name": "Ada"}
    assert stream.read_calls == 3
    assert stream.returned_lengths == [CHUNK_SIZE, len(SECOND_CHUNK), 0]

    assert parser.parse(name_schema, req, location="json") == {"name": "Ada"}
    assert stream.read_calls == 3

    state = parser.get_body_state(req)
    assert state.complete is True
    assert state.body == PAYLOAD
    assert state.digest.sha256 == _sha256(PAYLOAD)


def test_flask_counting_stream_behind_wsgi_input_reuse_without_reread(name_schema):
    parser = CountingFlaskParser()
    stream = CountingSyncStream(PAYLOAD)
    # No direct stream override: Werkzeug wraps wsgi.input in its safe
    # LimitedStream, so the countable stream sits one layer below the parser.
    req = flask.Request(_wsgi_environ(stream, content_length=len(PAYLOAD)))

    assert parser.parse(name_schema, req, location="json") == {"name": "Ada"}
    reads_after_first = stream.read_calls
    assert reads_after_first >= 2

    assert parser.parse(name_schema, req, location="json") == {"name": "Ada"}
    assert stream.read_calls == reads_after_first

    state = parser.get_body_state(req)
    assert state.complete is True
    assert state.body == PAYLOAD


def test_flask_partial_behind_wsgi_input_carries_partial_digest(name_schema):
    parser = CountingFlaskParser()
    stream = CountingSyncStream(PAYLOAD, fail_on_call=2)
    req = flask.Request(_wsgi_environ(stream, content_length=len(PAYLOAD)))

    with pytest.raises(HTTPException) as exc_info:
        parser.parse(name_schema, req, location="json")

    assert exc_info.value.code == 422
    raised_error = exc_info.value.exc
    assert isinstance(raised_error, ValidationError)
    assert raised_error.body_read_error.partial_body == FIRST_CHUNK
    assert raised_error.body_read_error.read_calls == 2
    assert stream.read_calls == 2
    assert parser.get_body_state(req).complete is False


def test_flask_custom_error_handler_summary_over_http_style_handoff(name_schema):
    parser = CountingFlaskParser()

    @parser.error_handler
    def handle_digest(error, req, schema, *, error_status_code, error_headers):
        raise DigestSummary(
            digest=error.body_digest.to_dict(),
            partial_body=error.body_read_error.partial_body,
            read_calls=error.body_read_error.read_calls,
        )

    stream = CountingSyncStream(PAYLOAD, fail_on_call=2)
    req = flask.Request(_wsgi_environ(stream, content_length=len(PAYLOAD)))
    req.stream = stream

    with pytest.raises(DigestSummary) as exc_info:
        parser.parse(name_schema, req, location="json")
    assert exc_info.value.partial_body == FIRST_CHUNK
    assert exc_info.value.digest["complete"] is False
    assert exc_info.value.digest["read_calls"] == 2
    assert stream.read_calls == 2


def test_flask_mock_request_with_empty_data_keeps_legacy_missing_contract():
    # Mirrors tests/test_flaskparser.py::test_load_json_returns_missing_if_no_data
    # for the application/json case: a non-binary test double must fall back
    # to the legacy get_data path instead of spinning on Mock chunks.
    from unittest import mock

    req = mock.Mock()
    req.mimetype = "application/json"
    req.get_data.return_value = ""
    schema = Schema.from_dict({"foo": fields.Raw()})()

    assert CountingFlaskParser().load_json(req, schema) is core.missing
