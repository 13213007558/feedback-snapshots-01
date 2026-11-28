from functools import partial

import pytest

from itsdangerous.exc import BadSignature
from itsdangerous.exc import PayloadBudgetExceeded
from itsdangerous.exc import SignatureBudgetExceeded
from itsdangerous.url_safe import URLSafeSerializer
from itsdangerous.url_safe import URLSafeTimedSerializer
from test_itsdangerous.test_serializer import TestSerializer
from test_itsdangerous.test_timed import TestTimedSerializer


class TrackingSerializer(URLSafeSerializer):
    recovery_attempts = 0

    def load_payload(self, payload, *args, **kwargs):
        type(self).recovery_attempts += 1
        return super().load_payload(payload, *args, **kwargs)


class TestURLSafeSerializer(TestSerializer):
    @pytest.fixture()
    def serializer_factory(self):
        return partial(URLSafeSerializer, secret_key="secret-key")

    @pytest.fixture(params=({"id": 42}, pytest.param("a" * 1000, id="zlib")))
    def value(self, request):
        return request.param


class TestURLSafeTimedSerializer(TestURLSafeSerializer, TestTimedSerializer):
    @pytest.fixture()
    def serializer_factory(self):
        return partial(URLSafeTimedSerializer, secret_key="secret-key")


class TestBudgets:
    def test_compressed_and_uncompressed_samples(self):
        serializer = URLSafeSerializer(
            "secret-key", auth_budget=1000, body_budget=5000
        )
        compressed_value = "a" * 1000
        uncompressed_value = {"id": 42}
        compressed_token = serializer.dumps(compressed_value)
        uncompressed_token = serializer.dumps(uncompressed_value)

        assert serializer.dump_payload(compressed_value).startswith(b".")
        assert not serializer.dump_payload(uncompressed_value).startswith(b".")
        assert serializer.loads(compressed_token) == compressed_value
        assert serializer.loads(uncompressed_token) == uncompressed_value

    def test_body_budget_exceeded_for_valid_compressed_signature(self):
        serializer = URLSafeSerializer("secret-key")
        value = "a" * 1000
        token = serializer.dumps(value)
        limited = URLSafeSerializer("secret-key", auth_budget=1000, body_budget=20)

        with pytest.raises(PayloadBudgetExceeded) as exc_info:
            limited.loads(token)

        assert exc_info.value.size > 20
        assert exc_info.value.budget == 20

    def test_body_budget_boundary(self):
        serializer = URLSafeSerializer("secret-key")
        value = "a" * 1000
        token = serializer.dumps(value)
        compressed_size = len(serializer.dump_payload(value).removeprefix(b"."))
        encoded = serializer.serializer.dumps(value).encode()

        assert URLSafeSerializer(
            "secret-key", body_budget=len(encoded)
        ).loads(token) == value

        with pytest.raises(PayloadBudgetExceeded) as exc_info:
            URLSafeSerializer(
                "secret-key", body_budget=len(encoded) - 1
            ).loads(token)

        assert exc_info.value.size == len(encoded)
        assert compressed_size < len(encoded)

    def test_uncompressed_body_budget_exceeded(self):
        serializer = URLSafeSerializer("secret-key")
        value = {"id": 42}
        token = serializer.dumps(value)
        json_size = len(serializer.serializer.dumps(value).encode())
        limited = URLSafeSerializer(
            "secret-key", body_budget=json_size - 1
        )

        with pytest.raises(PayloadBudgetExceeded) as exc_info:
            limited.loads(token)

        assert exc_info.value.size == json_size
        assert exc_info.value.budget == json_size - 1

    def test_auth_budget_stops_before_body_recovery(self):
        TrackingSerializer.recovery_attempts = 0
        serializer = TrackingSerializer("secret-key")
        token = serializer.dumps("a" * 1000)
        limited = TrackingSerializer("secret-key", auth_budget=10)

        with pytest.raises(SignatureBudgetExceeded) as exc_info:
            limited.loads(token)

        assert exc_info.value.size == len(token.encode())
        assert exc_info.value.budget == 10
        assert TrackingSerializer.recovery_attempts == 0

    def test_bad_signature_stops_before_body_recovery(self):
        TrackingSerializer.recovery_attempts = 0
        serializer = TrackingSerializer("secret-key", body_budget=5000)
        token = serializer.dumps("a" * 1000)

        with pytest.raises(BadSignature):
            serializer.loads(token[:-1])

        assert TrackingSerializer.recovery_attempts == 0

    @pytest.mark.parametrize("budget_name", ("auth_budget", "body_budget"))
    def test_negative_budget(self, budget_name):
        with pytest.raises(ValueError):
            URLSafeSerializer("secret-key", **{budget_name: -1})

    def test_timed_serializer_uses_auth_budget(self):
        serializer = URLSafeTimedSerializer("secret-key", auth_budget=10)
        token = serializer.dumps("a" * 1000)

        with pytest.raises(SignatureBudgetExceeded):
            serializer.loads(token)

    def test_timed_serializer_uses_body_budget(self):
        serializer = URLSafeTimedSerializer("secret-key", body_budget=20)
        token = serializer.dumps("a" * 1000)

        with pytest.raises(PayloadBudgetExceeded) as exc_info:
            serializer.loads(token)

        assert exc_info.value.budget == 20
