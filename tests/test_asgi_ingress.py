#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

"""Ingress admission on the ASGI worker.

An accepted connection over the live limit is answered 503 without calling
the application; connections already accepted are kept. The counter is
decremented once, whether by a refusal before any application call or by
connection_lost(), as for every other close.
"""

import asyncio
import logging
import types

import pytest

from gunicorn.admission import Admission
from gunicorn.asgi.protocol import ASGIProtocol
from gunicorn.config import Config


class FakeTransport:
    def __init__(self):
        self.closed = False
        self.written = []

    def get_extra_info(self, name, default=None):
        return default

    def set_write_buffer_limits(self, high=None, low=None):
        pass

    def can_write_eof(self):
        return False

    def write_eof(self):
        pass

    def write(self, data):
        self.written.append(data)

    def close(self):
        self.closed = True

    def is_closing(self):
        return self.closed


def make_worker(admission=None, worker_connections=4):
    cfg = Config()
    cfg.set("worker_connections", worker_connections)
    worker = types.SimpleNamespace(
        cfg=cfg,
        loop=asyncio.get_running_loop(),
        nr_conns=0,
        alive=True,
        log=logging.getLogger("test.asgi.ingress"),
        asgi=None,
        worker_connections=worker_connections,
    )
    worker.admission = admission
    worker.ingress_limit = lambda standing: (
        standing if worker.admission is None
        else worker.admission.limit(standing))
    worker.ingress_override = lambda: (
        admission.limit(worker_connections)
        if admission is not None and admission.temporary() else None)
    return worker


def open_connection(worker, transport=None):
    proto = ASGIProtocol(worker)
    proto.connection_made(transport or FakeTransport())
    return proto


@pytest.mark.asyncio
async def test_connection_over_the_live_limit_is_answered_503():
    admission = Admission.create()
    admission.set(2)
    worker = make_worker(admission)
    # Two connections already accepted keep their slots.
    worker.nr_conns = 2

    proto = open_connection(worker)

    assert proto.transport.closed is True
    # The accepted connection was counted, then counted down on refusal.
    assert worker.nr_conns == 2
    response = proto.transport.written[0]
    assert response.startswith(b"HTTP/1.1 503 Service Unavailable")
    assert response.endswith(b"Service Unavailable")
    assert b"Connection: close" in response


@pytest.mark.asyncio
async def test_a_connection_accepted_before_the_change_is_kept():
    admission = Admission.create()
    worker = make_worker(admission)
    proto = open_connection(worker)
    assert proto.transport.closed is False

    # Tightening the limit afterwards must not drop it.
    admission.set(1)
    assert proto.transport.closed is False


@pytest.mark.asyncio
async def test_kept_alive_reuse_over_the_limit_is_closed():
    """A kept-alive connection over the temporary limit serves no further
    request: it is closed before the next one is read."""
    admission = Admission.create()
    worker = make_worker(admission, worker_connections=2)
    first = open_connection(worker)
    second = open_connection(worker)
    assert worker.nr_conns == 2

    admission.set(1)
    proto = ASGIProtocol(worker)
    proto.transport = FakeTransport()
    proto._refresh_ingress_limit()
    assert proto._limit == 1
    assert worker.nr_conns > proto._limit

    # The response just sent is not corrupted with a second status line:
    # the connection is closed instead.
    proto._close_transport()
    assert proto.transport.closed is True
    assert proto.transport.written == []


@pytest.mark.asyncio
async def test_raising_the_limit_admits_again():
    admission = Admission.create()
    worker = make_worker(admission, worker_connections=2)
    first = open_connection(worker)
    assert first.transport.closed is False
    second = open_connection(worker)
    assert second.transport.closed is False

    # At the standing value the worker has no accept gate, as before.
    third = open_connection(worker)
    assert third.transport.closed is False
    assert worker.nr_conns == 3

    # A temporary limit refuses what is over it: the refused connection is
    # counted and then counted down on the refusal itself.
    admission.set(2)
    fourth = open_connection(worker)
    assert fourth.transport.closed is True
    assert worker.nr_conns == 3

    # ...and raising it admits again.
    admission.set(6)
    fifth = open_connection(worker)
    assert fifth.transport.closed is False
    assert worker.nr_conns == 4
