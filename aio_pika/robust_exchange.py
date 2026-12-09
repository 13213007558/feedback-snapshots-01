import asyncio
import warnings
from typing import Any, Dict, Set, Tuple, Union

import aiormq
from pamqp.common import Arguments

from .abc import (
    AbstractChannel,
    AbstractExchange,
    AbstractRobustExchange,
    ExchangeParamType,
    TimeoutType,
    get_exchange_name,
)
from .exchange import Exchange, ExchangeType
from .log import get_logger


log = get_logger(__name__)


class RobustExchange(Exchange, AbstractRobustExchange):
    """Exchange abstraction"""

    _bindings: Dict[Tuple[Union[AbstractExchange, str], str], Dict[str, Any]]
    # Unbound exchange-to-exchange bindings that a restore must not revive.
    _retired_bindings: Set[Tuple[str, str]]

    def __init__(
        self,
        channel: AbstractChannel,
        name: str,
        type: Union[ExchangeType, str] = ExchangeType.DIRECT,
        *,
        auto_delete: bool = False,
        durable: bool = False,
        internal: bool = False,
        passive: bool = False,
        arguments: Arguments = None,
    ):
        super().__init__(
            channel=channel,
            name=name,
            type=type,
            auto_delete=auto_delete,
            durable=durable,
            internal=internal,
            passive=passive,
            arguments=arguments,
        )

        self._bindings = {}
        self._retired_bindings = set()
        self.__restore_lock = asyncio.Lock()

    def _is_retired(
        self,
        exchange: ExchangeParamType,
        routing_key: str,
    ) -> bool:
        exchange_name = get_exchange_name(exchange)
        if (exchange_name, routing_key) in self._retired_bindings:
            return True
        retired = getattr(self.channel, "_retired_exchange_bindings", None)
        return (
            retired is not None
            and (self.name, exchange_name, routing_key) in retired
        )

    def _retire(self, exchange_name: str, routing_key: str) -> None:
        self._retired_bindings.add((exchange_name, routing_key))
        retired = getattr(self.channel, "_retired_exchange_bindings", None)
        if retired is not None:
            retired.add((self.name, exchange_name, routing_key))

    def _unretire(self, exchange_name: str, routing_key: str) -> None:
        self._retired_bindings.discard((exchange_name, routing_key))
        retired = getattr(self.channel, "_retired_exchange_bindings", None)
        if retired is not None:
            retired.discard((self.name, exchange_name, routing_key))

    async def restore(self, channel: Any = None) -> None:
        if channel is not None:
            warnings.warn(
                "Channel argument will be ignored because you "
                "don't need to pass this anymore.",
                DeprecationWarning,
            )
        async with self.__restore_lock:
            try:
                # special case for default exchange
                if self.name == "":
                    return

                await self.declare()

                for (exchange, routing_key), kwargs in tuple(
                    self._bindings.items()
                ):
                    if self._is_retired(exchange, routing_key):
                        continue
                    await self.bind(exchange, routing_key, **kwargs)
            except Exception:
                raise

    async def bind(
        self,
        exchange: ExchangeParamType,
        routing_key: str = "",
        *,
        arguments: Arguments = None,
        timeout: TimeoutType = None,
        robust: bool = True,
    ) -> aiormq.spec.Exchange.BindOk:
        result = await super().bind(
            exchange,
            routing_key=routing_key,
            arguments=arguments,
            timeout=timeout,
        )

        if robust:
            self._unretire(get_exchange_name(exchange), routing_key)
            self._bindings[(exchange, routing_key)] = dict(
                arguments=arguments,
            )

        return result

    async def unbind(
        self,
        exchange: ExchangeParamType,
        routing_key: str = "",
        arguments: Arguments = None,
        timeout: TimeoutType = None,
    ) -> aiormq.spec.Exchange.UnbindOk:
        # Record the intent before the RPC so a concurrent or late restore
        # can not reintroduce the binding that is being retired.
        exchange_name = get_exchange_name(exchange)
        self._retire(exchange_name, routing_key)
        for bound_exchange, bound_key in tuple(self._bindings):
            if (
                get_exchange_name(bound_exchange) == exchange_name
                and bound_key == routing_key
            ):
                self._bindings.pop((bound_exchange, bound_key), None)
        return await super().unbind(
            exchange,
            routing_key,
            arguments=arguments,
            timeout=timeout,
        )


__all__ = ("RobustExchange",)
