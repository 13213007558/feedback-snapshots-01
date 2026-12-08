"""Endpoint and run-environment resolution.

Topology selection order:

1. Explicit ``MIGLAB_*_URL`` variables (used by the orchestrator when it
   launches the lab on a host where it also spawns Redis).
2. The batch Linux fixture variables ``LAB_OLD_HOST/PORT`` and
   ``LAB_NEW_HOST/PORT`` (two dedicated real Redis servers).
3. Local loopback defaults (the orchestrator's ``redis_process`` helper
   replaces these with the ports/sockets it actually bound).
"""
from __future__ import annotations

import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qs, urlparse

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent
EVIDENCE_DIR = PACKAGE_DIR / "evidence"
RUNS_DIR = PACKAGE_DIR / "runs"

RUN_ID_ENV = "MIGLAB_RUN_ID"
RUN_DIR_ENV = "MIGLAB_RUN_DIR"
OLD_URL_ENV = "MIGLAB_OLD_REDIS_URL"
NEW_URL_ENV = "MIGLAB_NEW_REDIS_URL"
BROKER_URL_ENV = "MIGLAB_BROKER_URL"
COORD_URL_ENV = "MIGLAB_COORD_URL"

OLD_RESULT_DB = 11
NEW_RESULT_DB = 11
BROKER_DB = 12
COORD_DB = 12


@dataclass(frozen=True)
class Endpoint:
    """One Redis endpoint, reachable over TCP or a Unix domain socket."""

    name: str
    host: str | None = None
    port: int | None = None
    db: int = 0
    unix_socket: str | None = None
    password: str | None = None

    @classmethod
    def from_url(cls, name: str, url: str) -> "Endpoint":
        parsed = urlparse(url)
        scheme = parsed.scheme
        if scheme in ("unix", "socket") or scheme.endswith("+socket"):
            # redis+socket:///absolute/path.sock?db=11
            path = parsed.path
            if scheme.endswith("+socket") and not path:
                path = parsed.netloc + parsed.path
            query = parse_qs(parsed.query)
            db = int(query.get("db", ["0"])[0])
            return cls(name=name, unix_socket=path, db=db)
        if scheme not in ("redis", "rediss"):
            raise ValueError(f"unsupported Redis URL scheme: {url!r}")
        query = parse_qs(parsed.query)
        db = int(query.get("db", [str(parsed.path.lstrip("/") or 0)])[0])
        return cls(
            name=name,
            host=parsed.hostname or "127.0.0.1",
            port=parsed.port or 6379,
            db=db,
            password=parsed.password,
        )

    def client(self, **overrides):
        import redis

        kwargs = {
            "db": self.db,
            "password": self.password,
            "socket_timeout": 15,
            "socket_connect_timeout": 15,
            "health_check_interval": 30,
        }
        if self.unix_socket:
            kwargs["unix_socket_path"] = self.unix_socket
        else:
            kwargs["host"] = self.host or "127.0.0.1"
            kwargs["port"] = self.port or 6379
        kwargs.update(overrides)
        return redis.Redis(**kwargs)

    @property
    def url(self) -> str:
        """Celery/Kombu compatible URL for this endpoint."""
        if self.unix_socket:
            return f"redis+socket://{self.unix_socket}?db={self.db}"
        auth = f":{self.password}@" if self.password else ""
        return f"redis://{auth}{self.host}:{self.port}/{self.db}"

    def describe(self) -> dict:
        if self.unix_socket:
            return {"name": self.name, "transport": "unix-socket",
                    "socket": self.unix_socket, "db": self.db}
        return {"name": self.name, "transport": "tcp", "host": self.host,
                "port": self.port, "db": self.db}


@dataclass
class RunEnv:
    run_id: str
    run_dir: Path
    old: Endpoint
    new: Endpoint
    broker: Endpoint
    coord: Endpoint
    external: bool

    def as_child_env(self) -> dict[str, str]:
        return {
            RUN_ID_ENV: self.run_id,
            RUN_DIR_ENV: str(self.run_dir),
            OLD_URL_ENV: self.old.url,
            NEW_URL_ENV: self.new.url,
            BROKER_URL_ENV: self.broker.url,
            COORD_URL_ENV: self.coord.url,
        }


def default_run_id() -> str:
    return "r" + time.strftime("%Y%m%d%H%M%S") + "-" + uuid.uuid4().hex[:6]


def _lab_endpoints() -> tuple[Endpoint, Endpoint] | None:
    old_host = os.environ.get("LAB_OLD_HOST")
    new_host = os.environ.get("LAB_NEW_HOST")
    if not old_host or not new_host:
        return None
    old_port = int(os.environ.get("LAB_OLD_PORT") or 6379)
    new_port = int(os.environ.get("LAB_NEW_PORT") or 6379)
    password = os.environ.get("LAB_REDIS_PASSWORD") or os.environ.get("MIGLAB_REDIS_PASSWORD")
    old = Endpoint("old", host=old_host, port=old_port, db=OLD_RESULT_DB, password=password)
    new = Endpoint("new", host=new_host, port=new_port, db=NEW_RESULT_DB, password=password)
    return old, new


def load_run_env(run_id: str | None = None, run_dir: str | Path | None = None) -> RunEnv:
    """Resolve the run environment from process env / fixture variables."""
    rid = run_id or os.environ.get(RUN_ID_ENV) or default_run_id()
    rd = Path(run_dir or os.environ.get(RUN_DIR_ENV) or (RUNS_DIR / rid))
    rd.mkdir(parents=True, exist_ok=True)
    (rd / "logs").mkdir(exist_ok=True)

    old_url = os.environ.get(OLD_URL_ENV)
    new_url = os.environ.get(NEW_URL_ENV)
    broker_url = os.environ.get(BROKER_URL_ENV)
    coord_url = os.environ.get(COORD_URL_ENV)

    lab = None
    external = bool(old_url and new_url)
    if not old_url or not new_url:
        lab = _lab_endpoints()
        if lab is not None:
            old_ep, new_ep = lab
            old_url = old_url or old_ep.url
            new_url = new_url or new_ep.url
            external = True
        else:
            old_url = old_url or "redis://127.0.0.1:16391/11"
            new_url = new_url or "redis://127.0.0.1:16392/11"
            external = False

    old_ep = Endpoint.from_url("old", old_url)
    new_ep = Endpoint.from_url("new", new_url)
    if broker_url:
        broker_ep = Endpoint.from_url("broker", broker_url)
    elif lab is not None:
        broker_ep = Endpoint("broker", host=old_ep.host, port=old_ep.port,
                             db=BROKER_DB, password=old_ep.password)
    else:
        broker_ep = Endpoint("broker", host=old_ep.host or "127.0.0.1",
                             port=old_ep.port or 16391, db=BROKER_DB)
    if coord_url:
        coord_ep = Endpoint.from_url("coord", coord_url)
    elif lab is not None:
        coord_ep = Endpoint("coord", host=new_ep.host, port=new_ep.port,
                            db=COORD_DB, password=new_ep.password)
    else:
        coord_ep = Endpoint("coord", host=new_ep.host or "127.0.0.1",
                            port=new_ep.port or 16392, db=COORD_DB)

    return RunEnv(run_id=rid, run_dir=rd, old=old_ep, new=new_ep,
                  broker=broker_ep, coord=coord_ep, external=external)
