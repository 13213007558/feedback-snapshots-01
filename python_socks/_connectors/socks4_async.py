from __future__ import annotations

from .._abc import AsyncResolver, AsyncSocketStream
from .._helpers import is_ip_address
from .._protocols import socks4
from .._resolution import ResolutionLocation, ResolutionPlan, plan_resolution
from .._types import ProxyType
from .abc import AsyncConnector


class Socks4AsyncConnector(AsyncConnector):
    def __init__(
        self,
        user_id: str | None,
        rdns: bool | None,  # noqa: FBT001
        resolver: AsyncResolver,
        proxy_type: ProxyType | None = None,
    ) -> None:
        if proxy_type is None:
            proxy_type = ProxyType.SOCKS4
        super().__init__(proxy_type=proxy_type)

        if rdns is None:
            rdns = False

        self._user_id = user_id
        self._rdns = rdns
        self._resolver = resolver

    async def connect(
        self,
        stream: AsyncSocketStream,
        host: str,
        port: int,
        resolution: ResolutionPlan | None = None,
    ) -> socks4.ConnectReply:
        conn = socks4.Connection()

        if resolution is None:
            resolution = plan_resolution(self._proxy_type, host, self._rdns)

        if resolution.location == ResolutionLocation.LOCAL and not is_ip_address(host):
            _, host = await self._resolver.resolve(
                host,
                family=resolution.family,
            )

        request = socks4.ConnectRequest(host=host, port=port, user_id=self._user_id)
        data = conn.send(request)
        await stream.write(data)

        data = await stream.read_exactly(socks4.ConnectReply.SIZE)
        reply: socks4.ConnectReply = conn.receive(data)
        return reply
