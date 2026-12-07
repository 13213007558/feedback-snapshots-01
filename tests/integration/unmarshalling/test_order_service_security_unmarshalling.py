from base64 import b64encode

import pytest

from openapi_core.templating.security.exceptions import SecurityNotFound
from openapi_core.testing import MockRequest
from openapi_core.unmarshalling.request.unmarshallers import (
    V30RequestSecurityUnmarshaller,
)
from openapi_core.validation.request.exceptions import (
    SecurityValidationError,
)


@pytest.fixture(scope="class")
def schema_path(schema_path_factory):
    return schema_path_factory.from_file(
        "data/v3.0/order_service_security.yaml"
    )


@pytest.fixture(scope="class")
def request_unmarshaller(schema_path):
    return V30RequestSecurityUnmarshaller(schema_path)


class TestOrderServiceSecurityUnmarshalling:
    host_url = "http://orders.example.com"

    partner_key = "test-partner-key"
    partner_username = "test-partner"
    partner_password = "test-partner-secret"
    service_token = "test-service-token"

    @property
    def partner_basic_encoded(self):
        credentials = (
            f"{self.partner_username}:{self.partner_password}"
        ).encode("utf8")
        return str(b64encode(credentials), "utf8")

    def _request(self, headers):
        return MockRequest(
            self.host_url,
            "post",
            "/v1/orders",
            headers=headers,
        )

    def test_partner_requirement_returns_both_part_identities(
        self, request_unmarshaller
    ):
        request = self._request(
            {
                "X-Partner-Key": self.partner_key,
                "Authorization": (
                    f"Basic {self.partner_basic_encoded}"
                ),
            }
        )

        result = request_unmarshaller.unmarshal(request)

        assert not result.errors
        assert result.security == {
            "partner_key": self.partner_key,
            "partner_basic": self.partner_basic_encoded,
        }

    def test_service_requirement_returns_service_identity(
        self, request_unmarshaller
    ):
        request = self._request(
            {"Authorization": f"Bearer {self.service_token}"}
        )

        result = request_unmarshaller.unmarshal(request)

        assert not result.errors
        assert result.security == {
            "service_bearer": self.service_token,
        }

    def test_partner_requirement_missing_one_part_is_rejected(
        self, request_unmarshaller
    ):
        request = self._request(
            {"X-Partner-Key": self.partner_key}
        )

        result = request_unmarshaller.unmarshal(request)

        assert len(result.errors) == 1
        assert type(result.errors[0]) is SecurityValidationError
        assert type(result.errors[0].__cause__) is SecurityNotFound
        assert result.errors[0].__cause__.schemes == [
            ["partner_key", "partner_basic"],
            ["service_bearer"],
        ]
        assert result.security is None

    def test_no_requirement_satisfied_is_rejected(
        self, request_unmarshaller
    ):
        request = self._request({})

        result = request_unmarshaller.unmarshal(request)

        assert len(result.errors) == 1
        assert type(result.errors[0]) is SecurityValidationError
        assert type(result.errors[0].__cause__) is SecurityNotFound
        assert result.errors[0].__cause__.schemes == [
            ["partner_key", "partner_basic"],
            ["service_bearer"],
        ]
        assert result.security is None

    def test_both_requirements_satisfied_keeps_single_branch_identities(
        self, request_unmarshaller
    ):
        request = self._request(
            {
                "X-Partner-Key": self.partner_key,
                "Authorization": f"Bearer {self.service_token}",
            }
        )

        result = request_unmarshaller.unmarshal(request)

        assert not result.errors
        assert result.security == {
            "service_bearer": self.service_token,
        }
        assert "partner_key" not in result.security
        assert "partner_basic" not in result.security
