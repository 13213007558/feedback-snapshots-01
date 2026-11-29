from __future__ import annotations

from typing import Optional, Union

from wsproto.extensions import Extension


class FakeExtension(Extension):
    name = "fake"

    def __init__(
        self,
        offer_response: Optional[Union[bool, str]] = None,
        accept_response: Optional[Union[bool, str]] = None,
    ) -> None:
        self.offer_response = offer_response
        self.accepted_offer: Optional[str] = None
        self.offered: Optional[str] = None
        self.accept_response = accept_response

    def offer(self) -> Union[bool, str]:
        assert self.offer_response is not None
        return self.offer_response

    def finalize(self, offer: str) -> None:
        self.accepted_offer = offer

    def accept(self, offer: str) -> Union[bool, str]:
        assert self.accept_response is not None
        self.offered = offer
        return self.accept_response


class BrokenExtension(Extension):
    """An extension whose preparation fails with a normal configuration error."""

    name = "broken"

    def __init__(self) -> None:
        self._enabled = False

    def offer(self) -> Union[bool, str]:
        return "level=invalid"

    def accept(self, offer: str) -> Union[bool, str]:
        msg = "invalid extension configuration"
        raise ValueError(msg)

    def enabled(self) -> bool:
        return self._enabled
