from jsonschema.exceptions import ValidationError

from openapi_spec_validator.exceptions import OpenAPISpecValidatorError


class ValidatorDetectError(OpenAPISpecValidatorError):
    pass


class ReadBudgetExceededError(OpenAPISpecValidatorError):
    """Raised when a validation batch exhausts its file-read budget.

    The error belongs to the single spec whose next read would exceed the
    budget; other specs in the same batch keep validating.
    """

    def __init__(self, uri: str, remaining: int) -> None:
        self.uri = uri
        self.remaining = remaining
        super().__init__(
            f"Read budget exceeded while opening {uri} "
            f"(remaining reads: {remaining})"
        )


class OpenAPIValidationError(ValidationError):  # type: ignore
    pass


class ExtraParametersError(OpenAPIValidationError):
    pass


class ParameterDuplicateError(OpenAPIValidationError):
    pass


class UnresolvableParameterError(OpenAPIValidationError):
    pass


class DuplicateOperationIDError(OpenAPIValidationError):
    pass
