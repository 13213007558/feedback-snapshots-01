#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.
"""Integration coverage for the online header-limit generation boundary.

A real gunicorn (gthread) starts with a permissive field-size allowance.
One slow fragmented large-header request starts before a config-file cutover
and must finish under its start generation.  A keep-alive connection that
served a small request before the cutover reuses the SAME socket afterwards
and must observe the new, tighter limit immediately (431), rather than being
pinned to the old generation for the life of the connection.
"""

import http.client
import os
import signal
import socket
import subprocess
import sys
import threading
import time

import pytest

pytestmark = pytest.mark.skipif(
    sys.platform.startswith("win"), reason="gunicorn signal/reload tests are POSIX-only"
)

OLD_FIELD_SIZE = 32768
NEW_FIELD_SIZE = 16384
BIG_HEADER = 24000   # between the new and old generations
MID_HEADER = 12000   # inside the new generation


APP_SRC = """
def application(environ, start_response):
    body = b"ok\\n"
    start_response("200 OK", [
        ("Content-Type", "text/plain"),
        ("Content-Length", str(len(body))),
    ])
    return [body]
"""


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _write_config(path, port, field_size):
    path.write_text(
        f"""
bind = "127.0.0.1:{port}"
worker_class = "gthread"
workers = 1
threads = 16
keepalive = 30
timeout = 60
graceful_timeout = 30
control_socket_disable = True
loglevel = "info"
errorlog = {str(path.parent / "error.log")!r}
accesslog = {str(path.parent / "access.log")!r}
limit_request_line = 8190
limit_request_fields = 100
limit_request_field_size = {field_size}
""",
        encoding="utf-8",
    )


def _wait_http(port, timeout=40):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("GET", "/ready")
            resp = conn.getresponse()
            resp.read()
            conn.close()
            if resp.status == 200:
                return True
        except Exception:  # noqa: BLE001 - keep waiting for boot
            time.sleep(0.3)
    return False


def _raw_status_on_new_conn(header_size, timeout=20):
    conn = http.client.HTTPConnection("127.0.0.1", _PORT[0], timeout=timeout)
    try:
        headers = {"X-Trace-Data": "a" * header_size} if header_size else {}
        conn.request("GET", "/probe", headers=headers)
        resp = conn.getresponse()
        status = resp.status
        try:
            resp.read()
        except Exception:  # noqa: BLE001
            pass
        return status
    finally:
        conn.close()


_PORT = [0]


@pytest.fixture
def server(tmp_path):
    app_file = tmp_path / "app.py"
    app_file.write_text(APP_SRC, encoding="utf-8")
    conf = tmp_path / "gunicorn.conf.py"
    port = _free_port()
    _PORT[0] = port
    _write_config(conf, port, OLD_FIELD_SIZE)

    proc = subprocess.Popen(
        [sys.executable, "-m", "gunicorn", "-c", str(conf), "app:application"],
        cwd=str(tmp_path),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env={
            **os.environ,
            # Keep the environment's gunicorn location (the Linux lab runs
            # with PYTHONPATH=/work) and put the temp app directory first.
            "PYTHONPATH": os.pathsep.join(
                [str(tmp_path), os.environ.get("PYTHONPATH", "")]
            ).rstrip(os.pathsep),
        },
        preexec_fn=os.setsid,
    )
    try:
        if not _wait_http(port):
            diag = ""
            try:
                if proc.poll() is not None and proc.stdout is not None:
                    diag = proc.stdout.read(20000).decode(errors="replace")
            except Exception:  # noqa: BLE001
                pass
            log_tail = ""
            error_log = tmp_path / "error.log"
            if error_log.exists():
                log_tail = error_log.read_text(errors="replace")[-4000:]
            pytest.fail(f"gunicorn did not become ready:\n{diag}\n{log_tail}")
        yield proc, port, conf, tmp_path
    finally:
        if proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            except (ProcessLookupError, OSError):
                proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except OSError:
                    proc.kill()
                proc.wait()


def _paced_slow_request(port, result, started):
    """Send a 24 KiB header in small paced chunks; record the response code."""
    head = (
        f"GET /slow HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
        f"Connection: close\r\nX-Trace-Data: {'a' * BIG_HEADER}\r\n\r\n"
    ).encode("ascii")
    sock = None
    try:
        sock = socket.create_connection(("127.0.0.1", port), timeout=60)
        sock.settimeout(60)
        chunks = [head[i:i + 256] for i in range(0, len(head), 256)]
        pace = 0.03
        sock.sendall(chunks[0])
        started.set()
        for chunk in chunks[1:]:
            time.sleep(pace)
            sock.sendall(chunk)
        data = b""
        while b"\r\n\r\n" not in data:
            piece = sock.recv(65536)
            if not piece:
                break
            data += piece
        result["status"] = int(data.split(b"\r\n", 1)[0].split()[1])
    except Exception as exc:  # noqa: BLE001
        result["error"] = repr(exc)
    finally:
        if sock is not None:
            sock.close()


def test_header_limit_generation_boundaries(server):
    proc, port, conf, tmp_path = server

    # Old long-lived connection P: a small request before the cutover.
    keep = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    keep.request("GET", "/before", headers={"Connection": "keep-alive"})
    resp = keep.getresponse()
    assert resp.status == 200
    assert resp.read() == b"ok\n"

    # One slow fragmented large-header request is already in flight and its
    # Request snapshot was taken under the OLD permissive generation.
    slow_result = {}
    slow_started = threading.Event()
    slow_thread = threading.Thread(
        target=_paced_slow_request, args=(port, slow_result, slow_started), daemon=True
    )
    slow_thread.start()
    assert slow_started.wait(timeout=10)
    time.sleep(1.0)  # let the worker snapshot the request before the cutover

    # Cutover: withdraw the old allowance, publish the tighter new limit, HUP.
    _write_config(conf, port, NEW_FIELD_SIZE)
    os.kill(proc.pid, signal.SIGHUP)
    time.sleep(1.2)  # master reload + worker in-place refresh + drain window

    # The SAME keep-alive connection starts a new request after the cutover
    # with a header the new limit rejects but the old allowance accepted.
    keep.request(
        "GET", "/after-cutover",
        headers={"X-Trace-Data": "a" * BIG_HEADER, "Connection": "keep-alive"},
    )
    after = keep.getresponse()
    assert after.status == 431, (
        f"old keep-alive connection still used the old limit: {after.status}")
    try:
        after.read()
    except Exception:  # noqa: BLE001
        pass
    keep.close()

    # New connections observe the new generation too.
    assert _raw_status_on_new_conn(MID_HEADER) == 200
    assert _raw_status_on_new_conn(BIG_HEADER) == 431

    # The grandfathered fragmented request completes under its start limit.
    slow_thread.join(timeout=40)
    assert not slow_thread.is_alive()
    assert slow_result.get("status") == 200, slow_result

    # The worker applied the reload in place (the propagation path is logged).
    error_log = (tmp_path / "error.log").read_text(errors="replace")
    assert "Worker applied reloaded request header limits" in error_log
