import asyncio
from unittest import mock

import pytest
from marshmallow import Schema, ValidationError

from webargs import fields
from webargs.core import Parser

DEFAULT_MESSAGE = "Repeated values are not allowed for this field. Got 2 values."


class GetallMultiDict:
    """A local multidict which only supports ``get`` and ``getall``.

    ``getall`` mirrors the behavior of ``multidict.MultiDictProxy`` and raises
    for an absent key. Other multidicts may instead return an empty list.
    """

    def __init__(self, pairs):
        self._pairs = list(pairs)

    def get(self, key, default=None):
        for stored_key, value in self._pairs:
            if stored_key == key:
                return value
        return default

    def __contains__(self, key):
        return any(stored_key == key for stored_key, _ in self._pairs)

    def getall(self, key):
        values = [value for stored_key, value in self._pairs if stored_key == key]
        if not values:
            raise KeyError(key)
        return values


class AsyncQueryParser(Parser):
    """Parser exposing the same local multidict through async loading."""

    def load_querystring(self, req, schema):
        return self._makeproxy(req.query, schema)

    async def load_querystring_async(self, req, schema):
        await asyncio.sleep(0)
        return self._makeproxy(req.query, schema)

    __location_map__ = dict(
        Parser.__location_map__,
        query_async="load_querystring_async",
    )


class ReportSchema(Schema):
    report = fields.Str(data_key="report-id", load_default="daily")
    tags = fields.List(fields.Str(), data_key="tag")
    segment = fields.Tuple((fields.Str(), fields.Str()), data_key="pair")


def make_request(pairs):
    req = mock.Mock()
    req.query = GetallMultiDict(pairs)
    return req


STRICT_QUERY = [
    ("report-id", "a"),
    ("report-id", "b"),
    ("tag", "x"),
    ("tag", "y"),
    ("pair", "1"),
    ("pair", "2"),
]


def test_error_location_uses_data_key_for_sync_parse():
    parser = AsyncQueryParser()
    request = make_request(STRICT_QUERY)
    with pytest.raises(ValidationError) as excinfo:
        parser.parse(
            ReportSchema(), request, location="query", duplicate_scalar="raise"
        )
    assert excinfo.value.messages == {"query": {"report-id": [DEFAULT_MESSAGE]}}


def test_error_location_uses_data_key_for_async_parse():
    parser = AsyncQueryParser()
    request = make_request(STRICT_QUERY)

    async def parse():
        return await parser.async_parse(
            ReportSchema(),
            request,
            location="query_async",
            duplicate_scalar="raise",
        )

    with pytest.raises(ValidationError) as excinfo:
        asyncio.run(parse())
    assert excinfo.value.messages == {"query_async": {"report-id": [DEFAULT_MESSAGE]}}


def test_strict_route_keeps_collection_order_and_defaults():
    parser = AsyncQueryParser()
    parsed = parser.parse(
        ReportSchema(),
        make_request(
            [
                ("report-id", "a"),
                ("tag", "x"),
                ("tag", "y"),
                ("pair", "1"),
                ("pair", "2"),
            ]
        ),
        location="query",
        duplicate_scalar="raise",
    )
    assert parsed == {"report": "a", "tags": ["x", "y"], "segment": ("1", "2")}

    parsed = parser.parse(
        ReportSchema(),
        make_request([("tag", "x"), ("tag", "y"), ("pair", "1"), ("pair", "2")]),
        location="query",
        duplicate_scalar="raise",
    )
    assert parsed == {"report": "daily", "tags": ["x", "y"], "segment": ("1", "2")}


def test_compat_route_reuses_schema_with_legacy_behavior():
    parser = AsyncQueryParser()
    parsed = parser.parse(
        ReportSchema(),
        make_request(
            [("report-id", "a"), ("report-id", "b"), ("tag", "x"), ("tag", "y")]
        ),
        location="query",
    )
    assert parsed == {"report": "a", "tags": ["x", "y"]}


def test_duplicate_collection_values_are_not_errors():
    parser = AsyncQueryParser()
    parsed = parser.parse(
        ReportSchema(),
        make_request([("tag", "x"), ("tag", "y"), ("pair", "1"), ("pair", "2")]),
        location="query",
        duplicate_scalar="raise",
    )
    assert parsed["tags"] == ["x", "y"]
    assert parsed["segment"] == ("1", "2")


def test_parser_level_policy_and_invalid_value():
    with pytest.raises(ValueError, match="Invalid duplicate_scalar"):
        AsyncQueryParser(duplicate_scalar="unknown")

    parser = AsyncQueryParser(duplicate_scalar="raise")
    with pytest.raises(ValidationError):
        parser.parse(
            ReportSchema(),
            make_request([("report-id", "a"), ("report-id", "b")]),
            location="query",
        )


def test_duplicate_policy_ignores_absent_scalar_keys():
    parser = AsyncQueryParser()
    parsed = parser.parse(
        ReportSchema(),
        make_request([("tag", "x")]),
        location="query",
        duplicate_scalar="raise",
    )
    assert parsed == {"report": "daily", "tags": ["x"]}
