# Copyright 2026 The NATS Authors
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Connection-bound request outcomes.

The ordinary :meth:`nats.aio.client.Client.request` call keeps its existing
``Msg``/exception contract.  This module backs the optional
:meth:`Client.request_result` entry point (and ``request(..., return_result=True)``)
so a caller can tell apart the situations that matter when a connection
changes while a request is outstanding:

* :attr:`RequestState.PENDING` -- the request frame has not been handed to a
  transport yet.  It is still waiting on the connection where it was issued.
* :attr:`RequestState.SENT` -- the request frame was written to its connection
  and the call is waiting for a reply on that same connection generation.
* :attr:`RequestState.COMPLETED` -- a reply belonging to this request's
  connection generation arrived.
* :attr:`RequestState.NOT_SENT` -- the connection was lost before the frame
  reached the transport.  The request was definitely not delivered and the
  client will not publish it behind the caller's back.
* :attr:`RequestState.UNCONFIRMED` -- the frame was written, but the connection
  was lost before a reply arrived.  The service may or may not have processed
  it, so automatically retrying the business call is unsafe.
* :attr:`RequestState.TIMED_OUT` -- local terminal outcome: the caller's
  timeout expired before a reply. Cancelling the wait raises
  ``asyncio.CancelledError`` (``CANCELLED`` remains available for callers that
  inspect a result built around a cancelled wait).

Every result records the connection *generation* the request was bound to.
Replies are only accepted for the generation of the connection that is
currently reading them, so a reply that arrives late from an older connection
can never settle a newer request.
"""

from __future__ import annotations

import asyncio
import enum
from dataclasses import dataclass
from typing import Any, Optional


class RequestState(str, enum.Enum):
    """Outcome/state of a connection-bound request."""

    PENDING = "pending"
    """Waiting on the connection where the request was issued; not yet sent."""

    SENT = "sent"
    """The request frame was written and a reply is awaited on that connection."""

    COMPLETED = "completed"
    """A reply bound to this request's connection generation arrived."""

    NOT_SENT = "not_sent"
    """The connection was lost before the request frame reached a transport."""

    UNCONFIRMED = "unconfirmed"
    """The frame was written but the connection was lost before a reply; delivery is unknown."""

    TIMED_OUT = "timed_out"
    """No reply arrived before the caller's timeout."""

    CANCELLED = "cancelled"
    """The caller cancelled the wait; no reply was delivered."""


@dataclass(frozen=True)
class RequestResult:
    """Structured result of an optional :meth:`Client.request_result` call."""

    state: RequestState
    subject: str
    reply: str = ""
    generation: int = 0
    message: Optional[Any] = None
    error: Optional[BaseException] = None
    detail: str = ""

    @property
    def completed(self) -> bool:
        """Whether a reply for this request's generation was delivered."""
        return self.state is RequestState.COMPLETED

    @property
    def sent(self) -> bool:
        """Whether the request frame was handed to a transport at least once."""
        return self.state in (RequestState.SENT, RequestState.COMPLETED, RequestState.UNCONFIRMED)

    @property
    def delivery_unknown(self) -> bool:
        """Whether the service may or may not have received the request."""
        return self.state is RequestState.UNCONFIRMED

    @property
    def never_sent(self) -> bool:
        """Whether the request is known not to have reached a transport."""
        return self.state is RequestState.NOT_SENT

    @property
    def safe_to_retry(self) -> bool:
        """Whether the request is known not to have reached a transport.

        Only ``NOT_SENT`` (and a wait cancelled before any write) qualifies.
        A timed-out request may still have been delivered, so retrying it can
        duplicate the business call.
        """
        return self.state in (RequestState.NOT_SENT, RequestState.CANCELLED)

    def __str__(self) -> str:
        if self.detail:
            return f"nats: request {self.state.value}: {self.detail}"
        return f"nats: request {self.state.value}"


@dataclass
class _RequestEntry:
    """Internal per-call bookkeeping for one outstanding request."""

    token: bytes
    subject: str
    inbox: str
    future: "asyncio.Future[RequestResult]"
    generation: int = 0
    state: RequestState = RequestState.PENDING
    written: bool = False
    confirmed: bool = False
    settled: bool = False
    command: Optional[bytes] = None
    pending_key: bytes = b""
    old_style_sub: Optional[Any] = None
    old_style: bool = False

    @property
    def token_str(self) -> str:
        return self.token.decode(errors="replace")
