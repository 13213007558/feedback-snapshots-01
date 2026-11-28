import json
import zlib

from functools import partial

import pytest

from itsdangerous.encoding import base64_encode
from itsdangerous.exc import PayloadTooLarge
from itsdangerous.url_safe import URLSafeSerializer
from itsdangerous.url_safe import URLSafeTimedSerializer
from itsdangerous.url_safe import _bounded_decompress
from test_itsdangerous.test_serializer import TestSerializer
from test_itsdangerous.test_timed import TestTimedSerializer


class TestURLSafeSerializer(TestSerializer):
    @pytest.fixture()
    def serializer_factory(self):
        return partial(URLSafeSerializer, secret_key="secret-key")

    @pytest.fixture(params=({"id": 42}, pytest.param("a" * 1000, id="zlib")))
    def value(self, request):
        return request.param

    def _uncompressed_token(self, serializer: URLSafeSerializer, obj) -> str:
        # Build the legacy uncompressed representation directly: base64
        # of the JSON body with no leading compression marker.
        json_bytes = json.dumps(obj, separators=(",", ":")).encode()
        payload = base64_encode(json_bytes)
        assert not payload.startswith(b".")
        return serializer.make_signer().sign(payload).decode()

    def test_compressed_and_uncompressed_records_round_trip(self):
        serializer = URLSafeSerializer("secret-key")
        obj = {"blob": "A" * 1000}

        compressed = serializer.dumps(obj)
        assert compressed.startswith(".")
        assert serializer.loads(compressed) == obj

        uncompressed = self._uncompressed_token(serializer, obj)
        assert not uncompressed.startswith(".")
        assert serializer.loads(uncompressed) == obj

    def test_max_payload_size_enforced_for_uncompressed_record(self):
        serializer = URLSafeSerializer("secret-key", max_payload_size=64)
        obj = {"blob": "B" * 200}
        token = self._uncompressed_token(serializer, obj)

        with pytest.raises(PayloadTooLarge) as exc_info:
            serializer.loads(token)

        assert exc_info.value.max_size == 64

    def test_max_payload_size_enforced_for_compressed_record(self):
        serializer = URLSafeSerializer("secret-key", max_payload_size=128)
        token = serializer.dumps({"blob": "C" * 5000})
        assert token.startswith(".")

        with pytest.raises(PayloadTooLarge) as exc_info:
            serializer.loads(token)

        assert exc_info.value.max_size == 128

    def test_bounded_decompress_does_not_buffer_full_body(self):
        # A small wire payload that expands far beyond the budget.
        body = b"Z" * 1_000_000
        compressed = zlib.compress(body, 9)
        assert len(compressed) < len(body)

        with pytest.raises(PayloadTooLarge) as exc_info:
            _bounded_decompress(compressed, 1024)

        # It stops after at most one byte past the budget rather than
        # materializing the whole expanded body.
        assert exc_info.value.actual_size <= 1025

    def test_bounded_decompress_without_limit(self):
        body = b"Q" * 5000
        assert _bounded_decompress(zlib.compress(body), None) == body


class TestURLSafeTimedSerializer(TestURLSafeSerializer, TestTimedSerializer):
    @pytest.fixture()
    def serializer_factory(self):
        return partial(URLSafeTimedSerializer, secret_key="secret-key")
