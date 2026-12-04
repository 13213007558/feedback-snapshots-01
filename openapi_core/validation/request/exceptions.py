from dataclasses import dataclass
from typing import TYPE_CHECKING
from typing import Iterable

from jsonschema_path import SchemaPath

from openapi_core.datatypes import Parameters
from openapi_core.exceptions import OpenAPIError
from openapi_core.validation.exceptions import ValidationError
from openapi_core.validation.schemas.exceptions import ValidateError

if TYPE_CHECKING:
    from openapi_core.body import BodyReadQuotaExceeded


@dataclass
class ParametersError(Exception):
    parameters: Parameters
    errors: Iterable[OpenAPIError]


class RequestValidationError(ValidationError):
    """Request validation error"""


class RequestBodyValidationError(RequestValidationError):
    def __str__(self) -> str:
        if self.__cause__ is not None:
            return f"Request body validation error: {self.__cause__}"
        return "Request body validation error"


class InvalidRequestBody(RequestBodyValidationError, ValidateError):
    """Invalid request body"""


class RequestBodyReadQuotaExceeded(RequestBodyValidationError):
    """Request body reading stopped at the shared per-request read quota.

    Raised when the body stream or buffered body crosses the
    :class:`~openapi_core.body.BodyReadQuota` attached to the validation
    call. The original quota error is chained as ``__cause__`` and the
    observable counters are mirrored here for verification.
    """

    def __init__(self, quota_error: "BodyReadQuotaExceeded"):
        super().__init__()
        self.limit = quota_error.limit
        self.used = quota_error.used
        self.requested = quota_error.requested
        self.quota_error = quota_error

    def __str__(self) -> str:
        return (
            "Request body read quota exceeded: "
            f"limit={self.limit} bytes, accepted={self.used}, "
            f"next segment={self.requested}"
        )


class MissingRequestBodyError(RequestBodyValidationError):
    """Missing request body error"""


class MissingRequestBody(MissingRequestBodyError):
    def __str__(self) -> str:
        return "Missing request body"


class MissingRequiredRequestBody(MissingRequestBodyError):
    def __str__(self) -> str:
        return "Missing required request body"


@dataclass
class ParameterValidationError(RequestValidationError):
    name: str
    location: str

    @classmethod
    def from_spec(cls, spec: SchemaPath) -> "ParameterValidationError":
        name = (spec / "name").read_str()
        location = (spec / "in").read_str()
        return cls(name, location)

    def __str__(self) -> str:
        return f"{self.location.title()} parameter error: {self.name}"


class InvalidParameter(ParameterValidationError, ValidateError):
    def __str__(self) -> str:
        return f"Invalid {self.location} parameter: {self.name}"


class MissingParameterError(ParameterValidationError):
    """Missing parameter error"""


class MissingParameter(MissingParameterError):
    def __str__(self) -> str:
        return f"Missing {self.location} parameter: {self.name}"


class MissingRequiredParameter(MissingParameterError):
    def __str__(self) -> str:
        return f"Missing required {self.location} parameter: {self.name}"


class SecurityValidationError(RequestValidationError):
    pass


class InvalidSecurity(SecurityValidationError, ValidateError):
    """Invalid security"""
