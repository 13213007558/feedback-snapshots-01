#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

"Bare-bones implementation of statsD's protocol, client-side"

import logging
import socket
import time
from re import sub

from gunicorn import util
from gunicorn.glogging import Logger

# Instrumentation constants
METRIC_VAR = "metric"
VALUE_VAR = "value"
MTYPE_VAR = "mtype"
GAUGE_TYPE = "gauge"
COUNTER_TYPE = "counter"
HISTOGRAM_TYPE = "histogram"
TIMER_TYPE = "timer"

# A non-blocking socket gives up at once when the kernel send buffer fills up
# while the StatsD server or the network is congested, instead of stalling the
# worker that is emitting the metric. Samples that would block are dropped.
# Reconnect attempts and the warning logged while samples are dropped are rate
# limited so a long outage cannot spin on connect() or flood the error log.
RECONNECT_INTERVAL = 5.0
WARNING_INTERVAL = 60.0


class Statsd(Logger):
    """statsD-based instrumentation, that passes as a logger
    """
    def __init__(self, cfg):
        Logger.__init__(self, cfg)
        self.prefix = sub(r"^(.+[^.]+)\.*$", "\\g<1>.", cfg.statsd_prefix)

        if isinstance(cfg.statsd_host, str):
            address_family = socket.AF_UNIX
        elif cfg.statsd_host and util.is_ipv6(cfg.statsd_host[0]):
            address_family = socket.AF_INET6
        else:
            address_family = socket.AF_INET

        self.address_family = address_family
        self.statsd_host = cfg.statsd_host
        self.sock = self._connect()

        self.dogstatsd_tags = cfg.dogstatsd_tags

        # Samples dropped because sending would block or the socket is down.
        self.dropped = 0
        # When the socket may next be (re)opened, monotonic time.
        self.next_connect = 0.0
        # When the next backpressure warning may be logged, monotonic time.
        self.next_warning = 0.0

    def _connect(self):
        """Open and connect a non-blocking UDP socket.

        Returns None when the StatsD server cannot be reached; the socket is
        then opened lazily on the next metric, so the original process keeps
        running and recovers without a restart. Failures stay silent here: the
        caller records the dropped sample and rate-limits any warning.
        """
        try:
            sock = socket.socket(self.address_family, socket.SOCK_DGRAM)
            sock.setblocking(False)
            sock.connect(self.statsd_host)
            return sock
        except Exception:
            return None

    # Log errors and warnings
    def critical(self, msg, *args, **kwargs):
        Logger.critical(self, msg, *args, **kwargs)
        self.increment("gunicorn.log.critical", 1)

    def error(self, msg, *args, **kwargs):
        Logger.error(self, msg, *args, **kwargs)
        self.increment("gunicorn.log.error", 1)

    def warning(self, msg, *args, **kwargs):
        Logger.warning(self, msg, *args, **kwargs)
        self.increment("gunicorn.log.warning", 1)

    def exception(self, msg, *args, **kwargs):
        Logger.exception(self, msg, *args, **kwargs)
        self.increment("gunicorn.log.exception", 1)

    # Special treatment for info, the most common log level
    def info(self, msg, *args, **kwargs):
        self.log(logging.INFO, msg, *args, **kwargs)

    # skip the run-of-the-mill logs
    def debug(self, msg, *args, **kwargs):
        self.log(logging.DEBUG, msg, *args, **kwargs)

    def log(self, lvl, msg, *args, **kwargs):
        """Log a given statistic if metric, value and type are present
        """
        try:
            extra = kwargs.get("extra", None)
            if extra is not None:
                metric = extra.get(METRIC_VAR, None)
                value = extra.get(VALUE_VAR, None)
                typ = extra.get(MTYPE_VAR, None)
                if metric and value is not None and typ:
                    if typ == GAUGE_TYPE:
                        self.gauge(metric, value)
                    elif typ == COUNTER_TYPE:
                        self.increment(metric, value)
                    elif typ == HISTOGRAM_TYPE:
                        self.histogram(metric, value)
                    elif typ == TIMER_TYPE:
                        self.timer(metric, value)
                    else:
                        pass

            # Log to parent logger only if there is something to say
            if msg:
                Logger.log(self, lvl, msg, *args, **kwargs)
        except Exception:
            Logger.warning(self, "Failed to log to statsd", exc_info=True)

    # access logging
    def access(self, resp, req, environ, request_time):
        """Measure request duration
        request_time is a datetime.timedelta
        """
        Logger.access(self, resp, req, environ, request_time)
        duration_in_ms = request_time.seconds * 1000 + float(request_time.microseconds) / 10 ** 3
        status = resp.status
        if isinstance(status, bytes):
            status = status.decode('utf-8')
        if isinstance(status, str):
            status = int(status.split(None, 1)[0])
        self.timer("gunicorn.request.duration", duration_in_ms)
        self.increment("gunicorn.requests", 1)
        self.increment("gunicorn.request.status.%d" % status, 1)

    # statsD methods
    # you can use those directly if you want
    def gauge(self, name, value):
        self._sock_send("{0}{1}:{2}|g".format(self.prefix, name, value))

    def increment(self, name, value, sampling_rate=1.0):
        self._sock_send("{0}{1}:{2}|c|@{3}".format(self.prefix, name, value, sampling_rate))

    def decrement(self, name, value, sampling_rate=1.0):
        self._sock_send("{0}{1}:-{2}|c|@{3}".format(self.prefix, name, value, sampling_rate))

    def timer(self, name, value):
        self._sock_send("{0}{1}:{2}|ms".format(self.prefix, name, value))

    def histogram(self, name, value):
        self._sock_send("{0}{1}:{2}|h".format(self.prefix, name, value))

    def _sock_send(self, msg):
        try:
            if isinstance(msg, str):
                msg = msg.encode("ascii")

            # http://docs.datadoghq.com/guides/dogstatsd/#datagram-format
            if self.dogstatsd_tags:
                msg = msg + b"|#" + self.dogstatsd_tags.encode('ascii')

            now = time.monotonic()
            if self.sock is None:
                # The socket was never opened or a previous send failed. Open
                # it lazily, at most once per interval, so a StatsD server that
                # comes back later is picked up by the same process.
                if now < self.next_connect:
                    self._record_drop()
                    return
                self.next_connect = now + RECONNECT_INTERVAL
                self.sock = self._connect()
                if self.sock is None:
                    self._record_drop()
                    return

            try:
                self.sock.send(msg)
            except BlockingIOError:
                # The kernel send buffer is full: the StatsD server or the
                # network cannot keep up. Drop this sample rather than block
                # the request thread. Nothing is buffered here, so a later
                # recovery only carries the metrics emitted after it.
                self.sock = self._reset_socket(self.sock)
                self._record_drop()
            except OSError:
                # The connected socket has gone bad. Close it and reopen on a
                # later metric; pending datagrams are discarded with it, which
                # keeps the outage window as a clear gap in the data.
                self.sock = self._reset_socket(self.sock)
                self.next_connect = time.monotonic() + RECONNECT_INTERVAL
                self._record_drop()
        except Exception:
            Logger.warning(self, "Error sending message to statsd", exc_info=True)

    def _record_drop(self):
        self.dropped += 1
        now = time.monotonic()
        if now >= self.next_warning:
            self.next_warning = now + WARNING_INTERVAL
            Logger.warning(
                self,
                "StatsD is unreachable or too slow; dropped %d metric(s)",
                self.dropped
            )
            self.dropped = 0

    @staticmethod
    def _reset_socket(sock):
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        return None
