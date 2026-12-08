"""Spawn two real redis-server processes for host-local runs.

The batch fixture normally supplies ``LAB_OLD_HOST/PORT`` and
``LAB_NEW_HOST/PORT`` (external mode).  This helper is used only when no
external endpoints are configured: it starts two real Redis servers,
preferring TCP loopback and falling back to Unix domain sockets (some
sandboxes forbid TCP bind but allow socket files in the run directory).
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

from migration_lab.endpoints import Endpoint


def find_redis_server() -> str | None:
    candidates = [
        os.environ.get("MIGLAB_REDIS_SERVER"),
        shutil.which("redis-server"),
        "/opt/homebrew/bin/redis-server",
        "/usr/local/bin/redis-server",
        "/usr/bin/redis-server",
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


def free_tcp_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


class LocalRedisPair:
    def __init__(self, run_dir: Path):
        self.run_dir = Path(run_dir) / "redis"
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.processes: list[subprocess.Popen] = []
        self.old: Endpoint | None = None
        self.new: Endpoint | None = None

    def _wait_up(self, endpoint: Endpoint, timeout: float = 6.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                client = endpoint.client(socket_timeout=1, socket_connect_timeout=1)
                client.ping()
                return True
            except Exception:
                time.sleep(0.1)
        return False

    def _start_one(self, name: str, db: int) -> Endpoint:
        binary = find_redis_server()
        if binary is None:
            raise RuntimeError(
                "redis-server not found; provide LAB_OLD_HOST/LAB_NEW_HOST "
                "or set MIGLAB_REDIS_SERVER")
        log_path = self.run_dir / f"{name}.redis.log"
        common = [
            binary, "--dir", str(self.run_dir),
            "--save", "", "--appendonly", "no", "--databases", "64",
            "--logfile", str(log_path),
        ]

        port = free_tcp_port()
        tcp_cmd = [*common, "--port", str(port), "--bind", "127.0.0.1"]
        proc = subprocess.Popen(tcp_cmd, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True)
        tcp_ep = Endpoint(name, host="127.0.0.1", port=port, db=db)
        if self._wait_up(tcp_ep):
            self.processes.append(proc)
            return tcp_ep
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

        socket_path = str(self.run_dir / f"{name}.sock")
        try:
            os.unlink(socket_path)
        except FileNotFoundError:
            pass
        uds_cmd = [*common, "--port", "0", "--unixsocket", socket_path,
                   "--unixsocketperm", "700"]
        proc = subprocess.Popen(uds_cmd, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, start_new_session=True)
        uds_ep = Endpoint(name, unix_socket=socket_path, db=db)
        if self._wait_up(uds_ep):
            self.processes.append(proc)
            return uds_ep
        proc.terminate()
        raise RuntimeError(
            f"real Redis '{name}' could not bind (TCP and UDS); "
            f"see {log_path}")

    def start(self) -> tuple[Endpoint, Endpoint]:
        self.old = self._start_one("old", 11)
        self.new = self._start_one("new", 11)
        return self.old, self.new

    def stop(self) -> None:
        for proc in reversed(self.processes):
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        self.processes.clear()
