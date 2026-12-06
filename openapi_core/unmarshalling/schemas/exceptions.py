from dataclasses import dataclass
from dataclasses import field
from typing import Any
from typing import Callable

from openapi_core.exceptions import OpenAPIError


class UnmarshalError(OpenAPIError):
    """Schema unmarshal operation error"""


class UnmarshallerError(UnmarshalError):
    """Unmarshaller error"""


@dataclass
class FormatterNotFoundError(UnmarshallerError):
    """Formatter not found to unmarshal"""

    type_format: str

    def __str__(self) -> str:
        return f"Formatter not found for {self.type_format} format"


@dataclass
class FormatConversionError(UnmarshallerError):
    """A selected schema's format converter failed.

    Unlike validation errors, this happens after the runtime branch
    (and therefore the converter) was already chosen. ``path`` keeps
    the original position inside the validated value so callers can
    tell which property failed to convert. ``branch`` carries the
    conversion-failed branch selection when converting through the
    webhook/request/response entry points.
    """

    value: Any
    type_format: str
    converter: Callable[..., Any]
    original_exception: BaseException
    path: tuple[Any, ...] = field(default_factory=tuple)
    branch: Any = field(default=None, compare=False, repr=False)

    def __str__(self) -> str:
        return (
            f"Failed to convert value for {self.type_format} format"
            f" at {list(self.path)}: {self.original_exception}"
        )

    def with_path(self, prefix: tuple[Any, ...]) -> "FormatConversionError":
        """Return a copy whose path is prefixed by the caller's location."""
        return FormatConversionError(
            self.value,
            self.type_format,
            self.converter,
            self.original_exception,
            prefix + self.path,
            self.branch,
        )
