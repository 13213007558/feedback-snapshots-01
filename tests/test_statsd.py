#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

import io
import logging
import os
import shutil
import socket
import tempfile
from datetime import timedelta
from types import SimpleNamespace
from unittest import mock

import pytest

from gunicorn.config import Config
from gunicorn.instrument.statsd import Statsd


class StatsdTestException(Exception):
    pass


class MockSocket:
    "Pretend to be a UDP socket"
    def __init__(self, failp, error=None):
        self.failp = failp
        self.error = error
        self.msgs = []  # accumulate messages for later inspection
        self.closed = False
        self.blocking = True

    def setblocking(self, flag):
        self.blocking = flag

    def send(self, msg):
        if self.error is not None:
            raise self.error
        if self.failp:
            raise StatsdTestException("Should not interrupt the logger")

        sock_dir = tempfile.mkdtemp()
        sock_file = os.path.join(sock_dir, "test.sock")

        server = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        client = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)

        try:
            server.bind(sock_file)
            client.connect(sock_file)

            client.send(msg)
            self.msgs.append(server.recv(1024))

        finally:
            client.close()
            server.close()
            shutil.rmtree(sock_dir)

    def close(self):
        self.closed = True

    def reset(self):
        self.msgs = []
        self.closed = False
        self.error = None


def test_statsd_fail():
    "UDP socket fails"
    logger = Statsd(Config())
    logger.sock = MockSocket(True)
    logger.info("No impact on logging")
    logger.debug("No impact on logging")
    logger.critical("No impact on logging")
    logger.error("No impact on logging")
    logger.warning("No impact on logging")
    logger.exception("No impact on logging")


def test_statsd_host_initialization():
    c = Config()
    c.set('statsd_host', 'unix:test.sock')
    logger = Statsd(c)
    logger.info("Can be initialized and used with a UDS socket")

    # Can be initialized and used with a UDP address
    c.set('statsd_host', 'host:8080')
    logger = Statsd(c)
    logger.info("Can be initialized and used with a UDP socket")


def test_dogstatsd_tags():
    c = Config()
    tags = 'yucatan,libertine:rhubarb'
    c.set('dogstatsd_tags', tags)
    logger = Statsd(c)
    logger.sock = MockSocket(False)
    logger.info("Twill", extra={"mtype": "gauge", "metric": "barb.westerly",
                                "value": 2})
    assert logger.sock.msgs[0] == b"barb.westerly:2|g|#" + tags.encode('ascii')


def test_instrument():
    logger = Statsd(Config())
    # Capture logged messages
    sio = io.StringIO()
    logger.error_log.addHandler(logging.StreamHandler(sio))
    logger.sock = MockSocket(False)

    # Regular message
    logger.info("Blah", extra={"mtype": "gauge", "metric": "gunicorn.test", "value": 666})
    assert logger.sock.msgs[0] == b"gunicorn.test:666|g"
    assert sio.getvalue() == "Blah\n"
    logger.sock.reset()

    # Only metrics, no logging
    logger.info("", extra={"mtype": "gauge", "metric": "gunicorn.test", "value": 666})
    assert logger.sock.msgs[0] == b"gunicorn.test:666|g"
    assert sio.getvalue() == "Blah\n"  # log is unchanged
    logger.sock.reset()

    # Debug logging also supports metrics
    logger.debug("", extra={"mtype": "gauge", "metric": "gunicorn.debug", "value": 667})
    assert logger.sock.msgs[0] == b"gunicorn.debug:667|g"
    assert sio.getvalue() == "Blah\n"  # log is unchanged
    logger.sock.reset()

    logger.critical("Boom")
    assert logger.sock.msgs[0] == b"gunicorn.log.critical:1|c|@1.0"
    logger.sock.reset()

    logger.access(SimpleNamespace(status="200 OK"), None, {}, timedelta(seconds=7))
    assert logger.sock.msgs[0] == b"gunicorn.request.duration:7000.0|ms"
    assert logger.sock.msgs[1] == b"gunicorn.requests:1|c|@1.0"
    assert logger.sock.msgs[2] == b"gunicorn.request.status.200:1|c|@1.0"


@pytest.mark.parametrize(
    ("metric_type", "expected"),
    [
        ("gauge", b"gunicorn.test:0|g"),
        ("counter", b"gunicorn.test:0|c|@1.0"),
        ("histogram", b"gunicorn.test:0|h"),
        ("timer", b"gunicorn.test:0|ms"),
    ],
)
def test_instrument_accepts_zero_value(metric_type, expected):
    logger = Statsd(Config())
    logger.sock = MockSocket(False)

    logger.debug("", extra={"mtype": metric_type, "metric": "gunicorn.test",
                            "value": 0})
    assert logger.sock.msgs == [expected]


def test_instrument_ignores_none_value():
    logger = Statsd(Config())
    logger.sock = MockSocket(False)

    logger.debug("", extra={"mtype": "histogram", "metric": "gunicorn.test",
                            "value": None})
    assert not logger.sock.msgs


def test_prefix():
    c = Config()
    c.set("statsd_prefix", "test.")
    logger = Statsd(c)
    logger.sock = MockSocket(False)

    logger.info("Blah", extra={"mtype": "gauge", "metric": "gunicorn.test", "value": 666})
    assert logger.sock.msgs[0] == b"test.gunicorn.test:666|g"


def test_prefix_no_dot():
    c = Config()
    c.set("statsd_prefix", "test")
    logger = Statsd(c)
    logger.sock = MockSocket(False)

    logger.info("Blah", extra={"mtype": "gauge", "metric": "gunicorn.test", "value": 666})
    assert logger.sock.msgs[0] == b"test.gunicorn.test:666|g"


def test_prefix_multiple_dots():
    c = Config()
    c.set("statsd_prefix", "test...")
    logger = Statsd(c)
    logger.sock = MockSocket(False)

    logger.info("Blah", extra={"mtype": "gauge", "metric": "gunicorn.test", "value": 666})
    assert logger.sock.msgs[0] == b"test.gunicorn.test:666|g"


def test_prefix_nested():
    c = Config()
    c.set("statsd_prefix", "test.asdf.")
    logger = Statsd(c)
    logger.sock = MockSocket(False)

    logger.info("Blah", extra={"mtype": "gauge", "metric": "gunicorn.test", "value": 666})
    assert logger.sock.msgs[0] == b"test.asdf.gunicorn.test:666|g"


@pytest.mark.parametrize(("address", "family", "destination"), [
    ("[::1]:8125", socket.AF_INET6, ("::1", 8125)),
    ("[2001:db8::1]:9125", socket.AF_INET6, ("2001:db8::1", 9125)),
    ("127.0.0.1:8125", socket.AF_INET, ("127.0.0.1", 8125)),
    ("localhost:8125", socket.AF_INET, ("localhost", 8125)),
    ("unix:/tmp/statsd.sock", socket.AF_UNIX, "/tmp/statsd.sock"),
])
def test_statsd_socket_address_family(address, family, destination):
    cfg = Config()
    cfg.set("statsd_host", address)
    with mock.patch("gunicorn.instrument.statsd.socket.socket") as socket_factory:
        logger = Statsd(cfg)
        socket_factory.assert_called_once_with(family, socket.SOCK_DGRAM)
        socket_factory.return_value.connect.assert_called_once_with(destination)
        socket_factory.return_value.setblocking.assert_called_once_with(False)
        logger.increment("requests", 1)
        socket_factory.return_value.send.assert_called_once_with(b"requests:1|c|@1.0")


def test_socket_is_nonblocking():
    "A congested StatsD server must never block the emitting worker"
    cfg = Config()
    cfg.set("statsd_host", "127.0.0.1:8125")
    with mock.patch("gunicorn.instrument.statsd.socket.socket") as socket_factory:
        Statsd(cfg)
        socket_factory.return_value.setblocking.assert_called_once_with(False)


def test_backpressure_drops_without_raising():
    "When the send buffer is full the sample is dropped, not buffered or retried"
    logger = Statsd(Config())
    congested = MockSocket(False, error=BlockingIOError())
    logger.sock = congested

    logger.increment("gunicorn.requests", 1)
    logger.increment("gunicorn.requests", 1)

    assert congested.closed
    assert logger.sock is None
    assert logger.dropped + 1 == 2  # one drop was reported in the rate-limited warning


def test_recovery_uses_a_new_socket_in_the_same_process():
    "After the outage the original process resumes emitting on a fresh socket"
    logger = Statsd(Config())
    logger.sock = MockSocket(False, error=BlockingIOError())

    logger.increment("gunicorn.requests", 1)
    assert logger.sock is None

    recovered = MockSocket(False)
    with mock.patch.object(logger, "_connect", return_value=recovered) as reconnect:
        logger.next_connect = 0.0
        logger.increment("gunicorn.requests", 1)
        reconnect.assert_called_once()

    assert logger.sock is recovered
    assert recovered.msgs == [b"gunicorn.requests:1|c|@1.0"]


def test_dropped_samples_leave_a_gap_during_the_outage():
    "Nothing queues the old samples, so recovery only carries new metrics"
    logger = Statsd(Config())
    logger.sock = MockSocket(False, error=BlockingIOError())

    for _ in range(3):
        logger.increment("gunicorn.requests", 1)
    assert logger.sock is None

    recovered = MockSocket(False)
    with mock.patch.object(logger, "_connect", return_value=recovered):
        logger.next_connect = 0.0
        logger.increment("gunicorn.requests", 1)

    assert len(recovered.msgs) == 1
    assert recovered.msgs == [b"gunicorn.requests:1|c|@1.0"]


def test_reconnect_is_rate_limited_while_down():
    "A long outage cannot trigger a reconnect attempt on every metric"
    logger = Statsd(Config())
    logger.sock = None
    logger.next_connect = float("inf")

    with mock.patch.object(logger, "_connect") as reconnect:
        for _ in range(5):
            logger.increment("gunicorn.requests", 1)
        reconnect.assert_not_called()


def test_broken_socket_is_closed_and_reopened():
    "A socket error discards the bad socket and its pending datagrams"
    logger = Statsd(Config())
    broken = MockSocket(False, error=OSError())
    logger.sock = broken

    logger.increment("gunicorn.requests", 1)

    assert broken.closed
    assert logger.sock is None

    recovered = MockSocket(False)
    with mock.patch.object(logger, "_connect", return_value=recovered):
        logger.next_connect = 0.0
        logger.increment("gunicorn.requests", 1)
    assert recovered.msgs == [b"gunicorn.requests:1|c|@1.0"]


def test_warning_is_rate_limited_while_samples_are_dropped():
    "Backpressure logs one summary instead of one traceback per metric"
    logger = Statsd(Config())
    logger.sock = None
    logger.next_connect = float("inf")
    logger.next_warning = float("inf")

    sio = io.StringIO()
    logger.error_log.addHandler(logging.StreamHandler(sio))

    for _ in range(10):
        logger.increment("gunicorn.requests", 1)

    assert sio.getvalue() == ""
    assert logger.dropped == 10


def test_connect_failure_keeps_process_alive_and_recovers_lazily():
    "If the first connect fails, a later metric opens the socket"
    cfg = Config()
    cfg.set("statsd_host", "127.0.0.1:8125")
    with mock.patch("gunicorn.instrument.statsd.socket.socket") as socket_factory:
        socket_factory.side_effect = OSError()
        logger = Statsd(cfg)
    assert logger.sock is None

    recovered = MockSocket(False)
    with mock.patch.object(logger, "_connect", return_value=recovered):
        logger.next_connect = 0.0
        logger.increment("gunicorn.requests", 1)
    assert logger.sock is recovered
    assert recovered.msgs == [b"gunicorn.requests:1|c|@1.0"]
