"""Request validation scope definitions.

The same request can enter OpenAPI Core through entries with different
validation ranges:

* proxy paths that only ask OpenAPI Core to check request headers (plus the
  other request parameters and security) use :data:`RequestValidationScope.HEADERS`;
  the body stream is never read and stays owned by the original reader;
* paths that must decode the body use :data:`RequestValidationScope.BODY`,
  optionally with one shared per-request :class:`~openapi_core.body.BodyReadQuota`;
* the default :data:`RequestValidationScope.FULL` runs the historical
  headers/parameters/security followed by body validation.
"""

from enum import Enum
from typing import Any
from typing import Dict
from typing import Optional
from typing import Union

from openapi_core.body import BodyReadQuota
from openapi_core.body import coerce_read_quota


class RequestValidationScope(str, Enum):
    """Expresses which validation stages an entry point is allowed to run."""

    HEADERS = "headers"
    BODY = "body"
    FULL = "full"


ScopeType = Union[RequestValidationScope, str]

_SCOPE_ALIASES = {
    "header": RequestValidationScope.HEADERS,
    "headers_only": RequestValidationScope.HEADERS,
    "parameters": RequestValidationScope.HEADERS,
    "params": RequestValidationScope.HEADERS,
    "body_only": RequestValidationScope.BODY,
    "body-validation": RequestValidationScope.BODY,
    "all": RequestValidationScope.FULL,
    "complete": RequestValidationScope.FULL,
    "full_validation": RequestValidationScope.FULL,
}


def normalize_scope(
    scope: ScopeType = RequestValidationScope.FULL,
) -> RequestValidationScope:
    """Coerce a scope enum or a supported string alias to a scope enum."""
    if isinstance(scope, RequestValidationScope):
        return scope
    if not isinstance(scope, str):
        raise TypeError(
            "scope must be a RequestValidationScope or a string, "
            f"got {type(scope).__name__}"
        )
    try:
        return RequestValidationScope(scope)
    except ValueError:
        alias = _SCOPE_ALIASES.get(scope)
        if alias is not None:
            return alias
        raise ValueError(
            f"Unsupported request validation scope: {scope!r}. "
            "Expected 'headers', 'body' or 'full'."
        )


def scope_call_kwargs(
    scope: ScopeType = RequestValidationScope.FULL,
    read_quota: Optional[Union[BodyReadQuota, int]] = None,
) -> Dict[str, Any]:
    """Build validator call kwargs for a scoped entry.

    Default scope/full and no quota produce an empty mapping, so the historical
    ``validator.validate(request)`` / ``validator.iter_errors(request)`` call
    shape is preserved for legacy custom validator subclasses and mocks.
    New scope/quota values are only forwarded when explicitly requested.
    """
    normalized = normalize_scope(scope)
    kwargs: Dict[str, Any] = {}
    if normalized is not RequestValidationScope.FULL:
        kwargs["scope"] = normalized
    quota = coerce_read_quota(read_quota)
    if quota is not None:
        kwargs["read_quota"] = quota
    return kwargs
