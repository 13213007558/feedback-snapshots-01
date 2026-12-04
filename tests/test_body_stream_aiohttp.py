"""Async-side regression for the single-consumption body handoff.

These tests exercise the real :class:`webargs.aiohttpparser.AIOHTTPParser`
with a countable in-memory async stream (the prompt's asynchronous
integration), plus a genuine ``aiohttp.web.Request`` built from a fed
``StreamReader`` for the complete-body reuse path.

The module skips itself when ``aiohttp`` is not installed; the shared async
pipeline is additionally covered without aiohttp in
``test_body_stream_cache.py`` via ``AsyncCoreStreamParser``.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Any
from unittest import mock

import pytest
from marshmallow import Schema, fields

aiohttp = pytest.importorskip("aiohttp")
import aiohttp.test_utils  # noqa: E402
from aiohttp import web  # noqa: E402
from aiohttp.streams import StreamReader  # noqa: E402

from webargs.aiohttpparser import AIOHTTPParser  # noqa: E402

PAYLOAD = json.dumps({"name": "Ada"}).encode("utf-8")
CHUNK_SIZE = 8
FIRST_CHUNK = PAYLOAD[:CHUNK_SIZE]


class CountingAsyncStream:
    """Countable in-memory async stream with optional failure on call N."""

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


class FakeAioRequest:
    """Duck-typed aiohttp request exposing the countable body stream."""

    def __init__(
        self,
        stream: Any,
        *,
        content_type: str = "application/json",
        body_exists: bool = True,
    ) -> None:
        self.content = stream
        self.content_type = content_type
        self.body_exists = body_exists


class CountingAioParser(AIOHTTPParser):
    BODY_CHUNK_SIZE = CHUNK_SIZE


class DigestSummary(Exception):
    def __init__(self, *, digest: dict[str, Any], partial_body: bytes, read_calls: int):
        super().__init__("body digest requested")
        self.digest = digest
        self.partial_body = partial_body
        self.read_calls = read_calls


@pytest.fixture
def name_schema() -> Schema:
    return Schema.from_dict({"name": fields.Str(required=True)})()


def _run(coro: Any) -> Any:
    return asyncio.run(coro)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_aiohttp_partial_read_returns_422_diagnostic_summary(name_schema):
    parser = CountingAioParser()
    stream = CountingAsyncStream(PAYLOAD, fail_on_call=2)
    req = FakeAioRequest(stream)

    with pytest.raises(web.HTTPUnprocessableEntity) as exc_info:
        _run(parser.async_parse(name_schema, req, location="json"))

    assert exc_info.value.status_code == 422
    body = json.loads(exc_info.value.text)
    assert set(body) == {"json"}
    message = body["json"][0]
    assert "could not be read to completion" in message
    assert (
        "1 chunk(s) / 8 byte(s) recovered across 2 underlying read call(s)" in message
    )

    state = parser.get_body_state(req)
    assert state.complete is False
    assert state.error.partial_body == FIRST_CHUNK
    assert state.error.read_calls == 2
    assert state.digest.sha256 == _sha256(FIRST_CHUNK)

    assert stream.read_calls == 2
    assert stream.returned_lengths == [CHUNK_SIZE]

    # Repeated calls replay the cached failure through the 422 handler without
    # consuming the stream any further.
    for _ in range(2):
        with pytest.raises(web.HTTPUnprocessableEntity):
            _run(parser.async_parse(name_schema, req, location="json"))
    assert stream.read_calls == 2


def test_aiohttp_complete_body_parsed_once_and_reused(name_schema):
    parser = CountingAioParser()
    stream = CountingAsyncStream(PAYLOAD)
    req = FakeAioRequest(stream)

    result = _run(parser.async_parse(name_schema, req, location="json"))
    assert result == {"name": "Ada"}

    assert stream.read_calls == 3
    assert stream.returned_lengths == [CHUNK_SIZE, len(PAYLOAD[CHUNK_SIZE:]), 0]

    assert _run(parser.async_parse(name_schema, req, location="json")) == result
    assert stream.read_calls == 3

    state = parser.get_body_state(req)
    assert state.complete is True
    assert state.body == PAYLOAD
    assert state.digest.complete is True
    assert state.digest.sha256 == _sha256(PAYLOAD)


def test_aiohttp_error_handler_receives_approved_digest(name_schema):
    parser = CountingAioParser()

    @parser.error_handler
    def handle_digest(error, req, schema, *, error_status_code, error_headers):
        raise DigestSummary(
            digest=error.body_digest.to_dict(),
            partial_body=error.body_read_error.partial_body,
            read_calls=error.body_read_error.read_calls,
        )

    stream = CountingAsyncStream(PAYLOAD, fail_on_call=2)
    req = FakeAioRequest(stream)

    with pytest.raises(DigestSummary) as exc_info:
        _run(parser.async_parse(name_schema, req, location="json"))

    summary = exc_info.value
    assert summary.partial_body == FIRST_CHUNK
    assert summary.read_calls == 2
    assert summary.digest["complete"] is False
    assert summary.digest["length"] == CHUNK_SIZE
    assert summary.digest["sha256"] == _sha256(FIRST_CHUNK)
    assert stream.read_calls == 2


def test_aiohttp_real_request_stream_complete_reuse(name_schema):
    """A genuine aiohttp ``Request`` backed by a fed StreamReader works."""

    async def scenario() -> None:
        loop = asyncio.get_running_loop()
        reader = StreamReader(mock.Mock(), limit=1024, loop=loop)
        reader.feed_data(PAYLOAD)
        reader.feed_eof()
        req = aiohttp.test_utils.make_mocked_request(
            "POST",
            "/echo_json",
            headers={"Content-Type": "application/json"},
            payload=reader,
        )
        parser = AIOHTTPParser()  # default 8192-byte chunks

        result = await parser.async_parse(name_schema, req, location="json")
        assert result == {"name": "Ada"}

        state = parser.get_body_state(req)
        assert state.complete is True
        assert state.body == PAYLOAD
        assert state.read_calls == 2  # one full read + terminating EOF read

        assert await parser.async_parse(name_schema, req, location="json") == result
        assert parser.get_body_state(req).read_calls == 2

    _run(scenario())


def test_aiohttp_non_json_request_returns_missing_without_touching_stream():
    optional_schema = Schema.from_dict({"name": fields.Str()})()
    parser = CountingAioParser()
    stream = CountingAsyncStream(PAYLOAD)
    req = FakeAioRequest(stream, content_type="text/plain")

    assert _run(parser.async_parse(optional_schema, req, location="json")) == {}
    assert stream.read_calls == 0
    assert parser.get_body_state(req) is None
