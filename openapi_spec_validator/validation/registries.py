from collections import defaultdict
from collections.abc import Mapping
from typing import TYPE_CHECKING

from openapi_spec_validator.validation.keywords import KeywordValidator

if TYPE_CHECKING:
    from openapi_spec_validator.location import LocationTracer


class KeywordValidatorRegistry(defaultdict[str, KeywordValidator]):
    def __init__(
        self,
        keyword_validators: Mapping[str, type[KeywordValidator]],
        location_tracer: "LocationTracer | None" = None,
    ):
        super().__init__()
        self.keyword_validators = keyword_validators
        self.location_tracer = location_tracer

    def __missing__(self, keyword: str) -> KeywordValidator:
        if keyword not in self.keyword_validators:
            raise KeyError(keyword)
        cls = self.keyword_validators[keyword]
        self[keyword] = cls(self)
        return self[keyword]
