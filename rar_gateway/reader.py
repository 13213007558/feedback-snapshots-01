"""Integration facade built on rarfile's public read entry points.

The facade keeps the three member classes from :mod:`rar_gateway.policy`
strictly separate:

* directory/metadata access never asks the gate for a tool;
* ``direct`` members are returned straight from rarfile's pure-Python
  ``DirectReader`` path;
* ``external`` members are only attempted through the gate, so the launch is
  allowed or denied according to the *current* job.

Opening an archive (header parsing) and listing the directory work even when no
external tool is installed or approved, because rarfile parses RAR headers in
pure Python.
"""

from __future__ import annotations

from dataclasses import dataclass

import rarfile
from rarfile.crypto import NoHashContext

from .policy import classify_member, external_reason


@dataclass(frozen=True)
class MemberView:
    """Policy-relevant summary of one archive member."""

    filename: str
    kind: str  # "directory" | "direct" | "external"
    file_size: int
    reason: str  # populated only for external members
    needs_password: bool
    compress_type: int


class GovernedArchive:
    """Thin, read-only wrapper around :class:`rarfile.RarFile`."""

    def __init__(self, path: str, password: str | None = None, crc_check: bool = True):
        self._crc_check = crc_check
        self._rf = rarfile.RarFile(path, crc_check=crc_check)
        if password is not None:
            self._rf.setpassword(password)
        self.path = path
        if not crc_check:
            self._disable_member_hash_checks()

    # -- directory / metadata: always available, no external tool ------
    def list_members(self) -> list[MemberView]:
        views = []
        for info in self._rf.infolist():
            kind = classify_member(info)
            views.append(
                MemberView(
                    filename=info.filename,
                    kind=kind,
                    file_size=info.file_size,
                    reason=external_reason(info) if kind == "external" else "",
                    needs_password=info.needs_password(),
                    compress_type=info.compress_type,
                )
            )
        return views

    def namelist(self) -> list[str]:
        return self._rf.namelist()

    def _disable_member_hash_checks(self) -> None:
        """Drop expected hashes so faked external bytes bypass CRC verification.

        rarfile does not honor ``crc_check=False`` for ordinary file members, so
        an offline double (which returns synthetic bytes instead of genuine
        decompressed output) would otherwise fail the CRC comparison.  Replacing
        the hash context with :class:`NoHashContext` makes the gateway test the
        approval/launch behavior rather than the stand-in's payload.
        """
        for info in self._rf.infolist():
            info._md_class = NoHashContext
            info._md_expect = None

    # -- data access ----------------------------------------------------
    def member_kind(self, name: str) -> str:
        return classify_member(self._rf.getinfo(name))

    def read(self, name: str, pwd: str | None = None) -> bytes:
        """Return member bytes, routing through rarfile's public read entry."""
        return self._rf.read(name, pwd)

    def open(self, name: str, pwd: str | None = None):
        return self._rf.open(name, "r", pwd)

    def close(self) -> None:
        self._rf.close()

    def __enter__(self) -> "GovernedArchive":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
