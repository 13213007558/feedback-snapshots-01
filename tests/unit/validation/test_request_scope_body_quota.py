"""Contract tests for scoped request validation and shared body quota.

The scenario behind this module (see the task prompt):

* some proxy paths hand OpenAPI Core only the header/parameter/security
  check; the body stream stays owned by the original reader, which must be
  able to take the first segment after the headers stage stops;
* other paths must decode the body under one per-request shared read quota;
  with a deliberately small quota the body validation path reaches the
  limit at the second segment;
* the outcome is checked from three observable layers -- the underlying
  stream reads, the body bytes actually accepted/available, and the
  validation result;
* ordinary successful requests (buffered bytes and chunked streams alike)
  still run through to completion.
"""

import pytest

from openapi_core import BodyReadQuota
from openapi_core import BodyReadQuotaExceeded
from openapi_core import OpenAPI
from openapi_core import RequestBodyReadQuotaExceeded
from openapi_core import RequestValidationScope
from openapi_core import V31RequestValidator
from openapi_core.testing import ChunkedMemoryStream
from openapi_core.testing import MockRequest
from openapi_core.validation.request.exceptions import MissingRequiredParameter
from openapi_core.validation.request.exceptions import (
    RequestBodyValidationError,
)

HOST_URL = "http://proxy.example"
PATH = "/proxy/things"
HEADERS = {"X-Request-Id": "trace-0001"}

BODY = b'{"name":"alice","role":"analyst"}'
SEGMENTS = [BODY[index : index + 4] for index in range(0, len(BODY), 4)]
FIRST_SEGMENT = SEGMENTS[0]
SECOND_SEGMENT = SEGMENTS[1]
# A small quota equal to one segment: the first segment is accepted, the
# second segment is the one that crosses the shared budget.
SMALL_QUOTA_LIMIT = len(FIRST_SEGMENT)

SPEC_DICT = {
    "openapi": "3.1.0",
    "info": {
        "title": "Scoped request validation contract",
        "version": "1.0.0",
    },
    "paths": {
        PATH: {
            "post": {
                "parameters": [
                    {
                        "name": "X-Request-Id",
                        "in": "header",
                        "required": True,
                        "schema": {"type": "string", "minLength": 1},
                    }
                ],
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["name"],
                                "properties": {
                                    "name": {"type": "string"},
                                    "role": {"type": "string"},
                                },
                            }
                        }
                    },
                },
                "responses": {"200": {"description": "Accepted"}},
            }
        }
    },
}


@pytest.fixture(scope="module")
def app() -> OpenAPI:
    return OpenAPI.from_dict(SPEC_DICT)


def make_stream(segments=None) -> ChunkedMemoryStream:
    return ChunkedMemoryStream(segments if segments is not None else SEGMENTS)


def make_request(stream=None, data=None, headers=None) -> MockRequest:
    return MockRequest(
        HOST_URL,
        "post",
        PATH,
        headers=dict(HEADERS if headers is None else headers),
        data=data,
        body_stream=stream,
    )


class TestHeadersScopeHandoff:
    """Headers-only entries stop after headers and leave the stream intact."""

    @pytest.mark.parametrize(
        "entry",
        [
            lambda app, request: app.validate_request_headers(request),
            lambda app, request: app.validate_request(
                request, scope=RequestValidationScope.HEADERS
            ),
            lambda app, request: app.validate_request(
                request, scope="headers"
            ),
            lambda app, request: V31RequestValidator(app.spec).validate(
                request, scope=RequestValidationScope.HEADERS
            ),
        ],
        ids=[
            "dedicated_method",
            "scope_enum",
            "scope_string",
            "validator_class",
        ],
    )
    def test_header_entries_never_read_body_and_reader_takes_first_segment(
        self, app, entry
    ):
        stream = make_stream()
        request = make_request(stream=stream)

        entry(app, request)

        # Layer 1 (underlying reads): the headers stage performed zero reads.
        assert stream.read_count == 0
        assert stream.read_log == []

        # The original reader takes the first segment of the same stream.
        first = stream.read_segment()
        assert first == FIRST_SEGMENT
        assert stream.read_count == 1
        assert stream.read_log[0].returned == FIRST_SEGMENT

        # The rest of the same stream is still fully available.
        suffix = stream.read_all_segments()
        assert first + suffix == BODY
        assert stream.read_payloads == SEGMENTS

    def test_invalid_headers_raise_without_touching_body(self, app):
        stream = make_stream()
        request = make_request(stream=stream, headers={})

        with pytest.raises(MissingRequiredParameter):
            app.validate_request_headers(request)

        assert stream.read_count == 0
        assert stream.read_log == []


class TestBodyScopeSharedQuota:
    """Body entry decodes under one request-shared read quota."""

    def test_quota_reached_at_second_segment_three_layer_evidence(self, app):
        stream = make_stream()
        request = make_request(stream=stream)
        quota = BodyReadQuota(limit=SMALL_QUOTA_LIMIT)

        with pytest.raises(RequestBodyReadQuotaExceeded) as exc_info:
            app.validate_request_body(request, read_quota=quota)

        error = exc_info.value

        # Layer 3 (validation outcome): a request body validation error with
        # the quota counters and the low-level quota error chained as cause.
        assert isinstance(error, RequestBodyValidationError)
        assert error.limit == SMALL_QUOTA_LIMIT
        assert error.used == len(FIRST_SEGMENT)
        assert error.requested == len(SECOND_SEGMENT)
        assert isinstance(error.__cause__, BodyReadQuotaExceeded)
        assert error.__cause__.limit == SMALL_QUOTA_LIMIT

        # Layer 1 (underlying reads): exactly the first two segments were
        # pulled from the in-memory adapter; the breach is at segment two.
        assert stream.read_count == 2
        assert [record.sequence for record in stream.read_log] == [1, 2]
        assert [record.returned for record in stream.read_log] == [
            FIRST_SEGMENT,
            SECOND_SEGMENT,
        ]

        # Layer 2 (actually available body): the shared quota accepted only
        # the first segment; no later segment was charged or delivered.
        assert quota.used == len(FIRST_SEGMENT)
        assert quota.remaining == 0

    def test_iter_errors_and_full_scope_enforce_the_same_shared_quota(
        self, app
    ):
        stream = make_stream()
        request = make_request(stream=stream)
        quota = BodyReadQuota(limit=SMALL_QUOTA_LIMIT)

        errors = list(app.iter_request_body_errors(request, read_quota=quota))

        assert len(errors) == 1
        assert isinstance(errors[0], RequestBodyReadQuotaExceeded)
        assert stream.read_count == 2

        # Full scope runs headers first (they are valid) and then reaches the
        # same quota stop inside the body stage.
        full_stream = make_stream()
        full_request = make_request(stream=full_stream)
        full_quota = BodyReadQuota(limit=SMALL_QUOTA_LIMIT)

        with pytest.raises(RequestBodyReadQuotaExceeded):
            app.validate_request(
                full_request,
                scope=RequestValidationScope.FULL,
                read_quota=full_quota,
            )

        assert full_stream.read_count == 2
        assert full_quota.used == len(FIRST_SEGMENT)

    def test_integer_quota_limit_is_accepted(self, app):
        stream = make_stream()
        request = make_request(stream=stream)

        with pytest.raises(RequestBodyReadQuotaExceeded):
            app.validate_request_body(request, read_quota=SMALL_QUOTA_LIMIT)

        assert stream.read_count == 2


class TestOrdinarySuccessContinues:
    """Normal requests keep completing on the default and chunked paths."""

    def test_buffered_bytes_full_validation_and_unmarshal(self, app):
        request = make_request(data=BODY)

        assert app.validate_request(request) is None
        result = app.unmarshal_request(request)

        assert list(result.errors) == []
        assert result.body == {"name": "alice", "role": "analyst"}

    def test_chunked_body_with_adequate_quota_decodes_all_segments(self, app):
        stream = ChunkedMemoryStream(BODY, chunk_size=4)
        request = make_request(stream=stream)
        quota = BodyReadQuota(limit=len(BODY))

        app.validate_request_body(request, read_quota=quota)

        assert quota.used == len(BODY)
        assert stream.read_payloads == SEGMENTS

    def test_chunked_stream_unmarshalling_completes(self, app):
        stream = ChunkedMemoryStream(BODY, chunk_size=3)
        request = make_request(stream=stream)

        result = app.unmarshal_request(request)

        assert list(result.errors) == []
        assert result.body == {"name": "alice", "role": "analyst"}
        assert stream.read_count == len(
            [index for index in range(0, len(BODY), 3)]
        )

    def test_quota_is_per_request_and_later_request_completes(self, app):
        exhausted_stream = make_stream()
        exhausted_request = make_request(stream=exhausted_stream)
        exhausted_quota = BodyReadQuota(limit=SMALL_QUOTA_LIMIT)

        with pytest.raises(RequestBodyReadQuotaExceeded):
            app.validate_request_body(
                exhausted_request, read_quota=exhausted_quota
            )

        # A fresh request with its own quota (and a buffered body) succeeds;
        # the cached validator and the application are not poisoned.
        success_request = make_request(data=BODY)
        success_quota = BodyReadQuota(limit=1024)

        app.validate_request(success_request, read_quota=success_quota)

        assert success_quota.used == len(BODY)

    def test_default_validation_behavior_is_unchanged(self, app):
        request = MockRequest(
            HOST_URL,
            "post",
            PATH,
            headers=dict(HEADERS),
            data=BODY,
        )

        app.validate_request(request)
        app.validate_apicall_request(request)
        errors = list(app.iter_apicall_request_errors(request))

        assert errors == []
