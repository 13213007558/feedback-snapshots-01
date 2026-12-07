from base64 import b64encode

import pytest

from openapi_core.templating.security.exceptions import SecurityNotFound
from openapi_core.testing import MockRequest
from openapi_core.validation.request.exceptions import (
    SecurityValidationError,
)
from openapi_core.validation.request.validators import (
    V30RequestSecurityValidator,
)


@pytest.fixture(scope="class")
def schema_path(schema_path_factory):
    return schema_path_factory.from_file(
        "data/v3.0/order_service_security.yaml"
    )


@pytest.fixture(scope="class")
def request_validator(schema_path):
    return V30RequestSecurityValidator(schema_path)


class TestOrderServiceSecurityValidation:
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

    def test_partner_requirement_with_both_parts_is_approved(
        self, request_validator
    ):
        request = self._request(
            {
                "X-Partner-Key": self.partner_key,
                "Authorization": (
                    f"Basic {self.partner_basic_encoded}"
                ),
            }
        )

        assert list(request_validator.iter_errors(request)) == []
        request_validator.validate(request)

    def test_service_requirement_is_approved(self, request_validator):
        request = self._request(
            {"Authorization": f"Bearer {self.service_token}"}
        )

        assert list(request_validator.iter_errors(request)) == []
        request_validator.validate(request)

    def test_partner_requirement_missing_one_part_is_rejected(
        self, request_validator
    ):
        request = self._request(
            {"X-Partner-Key": self.partner_key}
        )

        errors = list(request_validator.iter_errors(request))

        assert len(errors) == 1
        assert type(errors[0]) is SecurityValidationError
        assert type(errors[0].__cause__) is SecurityNotFound
        assert errors[0].__cause__.schemes == [
            ["partner_key", "partner_basic"],
            ["service_bearer"],
        ]

        with pytest.raises(SecurityValidationError) as exc_info:
            request_validator.validate(request)
        assert type(exc_info.value.__cause__) is SecurityNotFound

    def test_no_requirement_satisfied_is_rejected(
        self, request_validator
    ):
        request = self._request({})

        errors = list(request_validator.iter_errors(request))

        assert len(errors) == 1
        assert type(errors[0]) is SecurityValidationError
        assert type(errors[0].__cause__) is SecurityNotFound
        assert errors[0].__cause__.schemes == [
            ["partner_key", "partner_basic"],
            ["service_bearer"],
        ]

        with pytest.raises(SecurityValidationError) as exc_info:
            request_validator.validate(request)
        assert type(exc_info.value.__cause__) is SecurityNotFound

    def test_both_requirements_satisfied_approves_a_single_branch(
        self, request_validator
    ):
        request = self._request(
            {
                "X-Partner-Key": self.partner_key,
                "Authorization": f"Bearer {self.service_token}",
            }
        )

        assert list(request_validator.iter_errors(request)) == []
        request_validator.validate(request)
