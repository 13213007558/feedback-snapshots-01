from ._errors import (
    ProxyConnectionError,
    ProxyError,
    ProxyTimeoutError,
)
from ._helpers import parse_proxy_url
from ._resolution import ResolutionLocation, ResolutionPlan, plan_resolution
from ._types import ProxyType
from ._version import __title__, __version__

__all__ = (
    "ProxyConnectionError",
    "ProxyError",
    "ProxyTimeoutError",
    "ProxyType",
    "ResolutionLocation",
    "ResolutionPlan",
    "__title__",
    "__version__",
    "parse_proxy_url",
    "plan_resolution",
)
