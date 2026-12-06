"""OpenAPI core unmarshalling request datatypes module"""

from dataclasses import dataclass
from dataclasses import field
from typing import Any
from typing import Optional

from openapi_core.datatypes import Parameters
from openapi_core.unmarshalling.datatypes import BaseUnmarshalResult
from openapi_core.validation.schemas.datatypes import SchemaBranchSelection


@dataclass
class RequestUnmarshalResult(BaseUnmarshalResult):
    body: Any | None = None
    parameters: Parameters = field(default_factory=Parameters)
    security: dict[str, str] | None = None
    branch: Optional[SchemaBranchSelection] = None

    @property
    def schema_branch(self) -> Optional[SchemaBranchSelection]:
        return self.branch

    @property
    def selected_branch(self) -> Optional[SchemaBranchSelection]:
        return self.branch

    @property
    def body_branch(self) -> Optional[SchemaBranchSelection]:
        return self.branch

    @property
    def branch_object(self) -> Any:
        return self.branch.object if self.branch is not None else None

    @property
    def branch_status(self) -> Optional[str]:
        if self.branch is None:
            return None
        return self.branch.status.value

    @property
    def branch_details(self) -> dict[str, Any]:
        if self.branch is None:
            return {}
        return self.branch.details()

    @property
    def branch_schema(self) -> Optional[Any]:
        if self.branch is None:
            return None
        return self.branch.selected_schema

    @property
    def selected_schema(self) -> Optional[Any]:
        return self.branch_schema

    @property
    def selected_branch_schema(self) -> Optional[Any]:
        return self.branch_schema

    @property
    def has_branch(self) -> bool:
        return self.branch is not None

    @property
    def multiple_branches_matched(self) -> bool:
        return self.branch.multiple_matches if self.branch else False

    @property
    def conversion_failed(self) -> bool:
        return bool(self.branch and self.branch.is_conversion_failed)
