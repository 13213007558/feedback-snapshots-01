from __future__ import annotations

import socket
from dataclasses import dataclass
from enum import Enum

from ._helpers import is_ip_address
from ._types import ProxyType


class ResolutionLocation(str, Enum):
    """Where a destination name is turned into an address."""

    IP = "ip"
    LOCAL = "local"
    PROXY = "proxy"


@dataclass(frozen=True)
class ResolutionPlan:
    location: ResolutionLocation
    host: str
    family: socket.AddressFamily
    local_dns_allowed: bool
    rdns: bool | None


def plan_resolution(
    proxy_type: ProxyType,
    host: str,
    rdns: bool | None,  # noqa: FBT001
    resolve_locally: bool | None = None,  # noqa: FBT001
) -> ResolutionPlan:
    """Return the effective resolution location for one connection.

    ``resolve_locally=None`` keeps the caller's existing ``rdns`` behavior
    exactly as before: SOCKS5 defaults to proxy-side resolution, SOCKS4
    defaults to local resolution, and HTTP CONNECT always leaves the name
    to the proxy.

    ``resolve_locally=True`` explicitly permits local DNS. It does not force
    local resolution, so the ``rdns`` setting still selects the location.

    ``resolve_locally=False`` explicitly forbids local DNS. In that case a
    destination name is always delivered to the proxy, even when the caller
    also asked for local resolution with ``rdns=False``. This is an explicit
    policy decision rather than an implicit change of legacy behavior.
    """
    if resolve_locally is not None and not isinstance(resolve_locally, bool):
        msg = "resolve_locally must be bool or None"
        raise TypeError(msg)

    local_dns_allowed = resolve_locally is not False

    if is_ip_address(host):
        return ResolutionPlan(
            location=ResolutionLocation.IP,
            host=host,
            family=socket.AF_UNSPEC,
            local_dns_allowed=local_dns_allowed,
            rdns=rdns,
        )

    if proxy_type == ProxyType.HTTP:
        return ResolutionPlan(
            location=ResolutionLocation.PROXY,
            host=host,
            family=socket.AF_UNSPEC,
            local_dns_allowed=local_dns_allowed,
            rdns=rdns,
        )

    if rdns is False:
        use_local = resolve_locally is not False
    elif rdns is True:
        use_local = False
    else:
        # Legacy per-protocol default.
        use_local = proxy_type == ProxyType.SOCKS4 and resolve_locally is not False

    if not use_local:
        return ResolutionPlan(
            location=ResolutionLocation.PROXY,
            host=host,
            family=socket.AF_UNSPEC,
            local_dns_allowed=local_dns_allowed,
            rdns=rdns,
        )

    family = socket.AF_INET if proxy_type == ProxyType.SOCKS4 else socket.AF_UNSPEC
    return ResolutionPlan(
        location=ResolutionLocation.LOCAL,
        host=host,
        family=family,
        local_dns_allowed=local_dns_allowed,
        rdns=rdns,
    )
