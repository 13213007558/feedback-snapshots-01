from dataclasses import dataclass
from dataclasses import field
from typing import TYPE_CHECKING
from typing import Iterable
from typing import Optional

from openapi_core.exceptions import OpenAPIError

if TYPE_CHECKING:
    from openapi_core.validation.schemas.datatypes import SchemaBranchSelection


class ValidateError(OpenAPIError):
    """Schema validate operation error"""


@dataclass
class InvalidSchemaValue(ValidateError):
    """Value not valid for schema"""

    value: str
    type: str | list[str]
    schema_errors: Iterable[Exception] = field(default_factory=list)
    # Branch information is contextual, not part of value equality.
    branch: Optional["SchemaBranchSelection"] = field(
        default=None, compare=False
    )

    def __str__(self) -> str:
        return (
            "Value {value} not valid for schema of type {type}: {errors}"
        ).format(value=self.value, type=self.type, errors=self.schema_errors)
