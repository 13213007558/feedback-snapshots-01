from typing import TYPE_CHECKING
from typing import Any
from typing import cast

from jsonschema.exceptions import ValidationError

from openapi_spec_validator.exceptions import OpenAPISpecValidatorError

if TYPE_CHECKING:
    from openapi_spec_validator.location import DiagnosticLocation


class ValidatorDetectError(OpenAPISpecValidatorError):
    pass


class OpenAPIValidationError(ValidationError):  # type: ignore
    location: "DiagnosticLocation | None"

    def __init__(
        self,
        *args: Any,
        location: "DiagnosticLocation | None" = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self.location = location

    @classmethod
    def create_from(
        cls,
        other: ValidationError,
    ) -> "OpenAPIValidationError":
        created = cast(
            OpenAPIValidationError,
            super().create_from(other),
        )
        location = getattr(other, "location", None)
        if location is not None:
            created.location = location
        return created


class ExtraParametersError(OpenAPIValidationError):
    pass


class ParameterDuplicateError(OpenAPIValidationError):
    pass


class UnresolvableParameterError(OpenAPIValidationError):
    pass


class DuplicateOperationIDError(OpenAPIValidationError):
    pass
