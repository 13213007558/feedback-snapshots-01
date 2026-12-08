"""Old/new PostgreSQL topology and the cutover authority boundary.

The two servers live on the lab's private experiment network.  Their LSN
address spaces are independent, so LSNs must never be compared *across*
servers.  Authority over a record is instead expressed through the load's
global monotonic sequence and a durable *fence*: everything at or below
``fence_seq`` is owned by the old slot, everything above by the new slot.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Optional

from .lsn import lsn_str


@dataclass(frozen=True)
class Server:
    """One PostgreSQL cluster participating in the migration."""

    name: str
    host: str
    port: int
    dbname: str
    user: str
    password: str
    slot: str
    plugin: str = "test_decoding"

    @property
    def dsn(self) -> str:
        return (
            f"host={self.host} port={self.port} dbname={self.dbname} "
            f"user={self.user} password={self.password}"
        )

    @property
    def replication_dsn(self) -> str:
        # REPLICATION attribute is required for a replication connection.
        return self.dsn + " replication=database"


@dataclass
class Topology:
    old: Server
    new: Server
    table: str = "orders"

    @classmethod
    def from_env(cls, prefix: str = "LAB") -> "Topology":
        """Build the topology from the LAB_* environment the fixture exports."""
        user = os.environ[f"{prefix}_USER"]
        password = os.environ[f"{prefix}_PASSWORD"]
        dbname = os.environ[f"{prefix}_DB"]
        experiment = os.environ.get("LAB_EXPERIMENT", "exp")
        old = Server(
            name="old",
            host=os.environ[f"{prefix}_OLD_HOST"],
            port=int(os.environ[f"{prefix}_OLD_PORT"]),
            dbname=dbname,
            user=user,
            password=password,
            slot=f"cdc_old_{experiment}",
        )
        new = Server(
            name="new",
            host=os.environ[f"{prefix}_NEW_HOST"],
            port=int(os.environ[f"{prefix}_NEW_PORT"]),
            dbname=dbname,
            user=user,
            password=password,
            slot=f"cdc_new_{experiment}",
        )
        return cls(old=old, new=new)


@dataclass
class CutoverPlan:
    """The durable description of who owns which records at cutover.

    ``fence_seq`` is the highest sequence the writer is allowed to commit to
    the old cluster.  The first authoritative new-cluster transaction is the
    one containing ``fence_seq + 1``.
    """

    fence_seq: int
    old_slot: str
    new_slot: str
    old_last_commit_lsn: Optional[int] = None
    old_last_xid: Optional[int] = None
    new_first_commit_lsn: Optional[int] = None
    new_first_xid: Optional[int] = None
    notes: list = field(default_factory=list)

    def describe(self) -> dict:
        return {
            "fence_seq": self.fence_seq,
            "old_slot": self.old_slot,
            "new_slot": self.new_slot,
            "old_last_confirmed_commit_lsn": (
                lsn_str(self.old_last_commit_lsn)
                if self.old_last_commit_lsn is not None
                else None
            ),
            "old_last_confirmed_xid": self.old_last_xid,
            "new_first_authoritative_commit_lsn": (
                lsn_str(self.new_first_commit_lsn)
                if self.new_first_commit_lsn is not None
                else None
            ),
            "new_first_authoritative_xid": self.new_first_xid,
            "first_authoritative_new_seq": self.fence_seq + 1,
        }
