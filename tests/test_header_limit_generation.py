#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.
"""Per-request generation boundary for the request-header limits.

A request captures ``limit_request_line`` / ``limit_request_fields`` /
``limit_request_field_size`` in a :class:`HeaderLimits` snapshot when it
starts.  Fragmented reads of that request keep judging against the
start-of-request generation; a later request (including one on a reused
keep-alive connection) reads the live configuration and sees a reload at
once.
"""

import os
import signal
from unittest import mock

import pytest

from gunicorn.config import Config
from gunicorn.http.errors import LimitRequestHeaders
from gunicorn.http.message import HeaderLimits
from gunicorn.http.parser import RequestParser
from gunicorn.workers.base import Worker


def _head(field_size):
    """A request whose X-Trace field line renders to about field_size bytes."""
    value_len = max(0, field_size - len("X-Trace: ") - 2)
    return (
        b"GET / HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        b"X-Trace: " + b"a" * value_len + b"\r\n"
        b"\r\n"
    )


def _raw_set(cfg, name, value):
    """Set a setting value bypassing validators (for defensive branches)."""
    cfg.settings[name].value = value


class TestHeaderLimitsSnapshot:

    def test_from_config_normalizes_defaults(self):
        cfg = Config()
        cfg.set("limit_request_line", 4094)
        cfg.set("limit_request_fields", 100)
        cfg.set("limit_request_field_size", 8190)

        limits = HeaderLimits.from_config(cfg)

        assert limits.request_line == 4094
        assert limits.fast_request_line == 4094
        assert limits.fields == 100
        assert limits.field_size == 8190
        assert limits.max_buffer_headers == 100 * (8190 + 2) + 4

    @pytest.mark.parametrize("raw_line,expected_line,expected_fast", [
        (0, 0, 1024 * 1024),          # unlimited for the Python parser
        (1234, 1234, 1234),
        (20000, 8190, 8190),          # above the protocol maximum clamps
    ])
    def test_request_line_normalization(self, raw_line, expected_line,
                                        expected_fast):
        cfg = Config()
        cfg.set("limit_request_line", raw_line)
        limits = HeaderLimits.from_config(cfg)
        assert limits.request_line == expected_line
        assert limits.fast_request_line == expected_fast

    def test_negative_request_line_clamps_to_protocol_max(self):
        cfg = Config()
        _raw_set(cfg, "limit_request_line", -1)  # validator rejects this
        limits = HeaderLimits.from_config(cfg)
        assert limits.request_line == 8190
        assert limits.fast_request_line == 8190

    @pytest.mark.parametrize("raw_fields", [0, 32769, 100000])
    def test_fields_clamped_to_max(self, raw_fields):
        cfg = Config()
        cfg.set("limit_request_fields", raw_fields)
        assert HeaderLimits.from_config(cfg).fields == 32768

    def test_negative_fields_clamped_to_max(self):
        cfg = Config()
        _raw_set(cfg, "limit_request_fields", -5)
        assert HeaderLimits.from_config(cfg).fields == 32768

    def test_zero_field_size_uses_default_maximum(self):
        cfg = Config()
        cfg.set("limit_request_field_size", 0)
        limits = HeaderLimits.from_config(cfg)
        assert limits.field_size == 8190

    def test_new_request_uses_live_config_after_change(self):
        """A new Request built after cfg.set() sees the new limit."""
        cfg = Config()
        cfg.set("http_parser", "python")
        cfg.set("limit_request_field_size", 100)

        # 60-byte field line is legal under the initial 100-byte generation.
        req_old = next(RequestParser(cfg, [_head(60)], None))
        assert req_old.limit_request_field_size == 100
        assert req_old.headers

        # Cutover to a tighter generation while the server keeps running.
        cfg.set("limit_request_field_size", 40)

        with pytest.raises(LimitRequestHeaders):
            next(RequestParser(cfg, [_head(60)], None))

        # A header inside the new generation is still accepted and snapshots
        # the new value.
        req_ok = next(RequestParser(cfg, [_head(20)], None))
        assert req_ok.limit_request_field_size == 40
        assert req_ok.headers

    def test_inflight_request_keeps_start_generation_across_live_change(self):
        """A cfg change during the first recv cannot re-judge the request.

        The Request snapshot is taken in ``Request.__init__`` before
        ``parse()`` reads any byte.  An iterable whose first block fetch
        changes the live config simulates a reload landing while a fragmented
        head is arriving; the in-flight request keeps its start generation.
        """
        cfg = Config()
        cfg.set("http_parser", "python")
        cfg.set("limit_request_field_size", 100)
        payload = _head(60)  # legal under 100, illegal under the new 40

        class ReloadingBlocks:
            def __init__(self):
                self.reloaded = False

            def __iter__(self):
                return self

            def __next__(self):
                if not self.reloaded:
                    self.reloaded = True
                    cfg.set("limit_request_field_size", 40)
                    return payload
                raise StopIteration

        blocks = ReloadingBlocks()
        req = next(RequestParser(cfg, blocks, None))  # must not raise
        assert blocks.reloaded is True
        assert req.limit_request_field_size == 100
        assert req.headers

    def test_worker_hup_refreshes_live_config_in_place(self):
        """The worker SIGHUP entry point reloads sources on the shared cfg."""
        cfg = Config()
        app = mock.Mock()
        log = mock.Mock()
        worker = Worker(1, os.getppid(), [], app, 30, cfg, log)

        worker.handle_hup(signal.SIGHUP, None)
        app.load_config.assert_called_once_with()
        log.info.assert_called()

        # A broken refresh must not kill the worker or replace the cfg.
        app.load_config.side_effect = RuntimeError("bad config")
        worker.handle_hup(signal.SIGHUP, None)
        log.exception.assert_called()
        assert worker.cfg is cfg

    def test_sighup_handler_is_part_of_worker(self):
        # init_signals() installs Worker.handle_hup for SIGHUP; keep the
        # handler surface explicit so the reload propagation is wired.
        assert callable(Worker.handle_hup)
        assert "handle_hup" in Worker.__dict__
