"""Persistence boundary for registered credentials.

``InMemoryCredentialRepository`` is the persistence stand-in used by the test
suite. It deliberately exposes only whole-record operations: there is no way
for a caller to write half a registration, and ``add`` rejects an
already-known credential id instead of overwriting it.
"""

from typing import Dict, List, Optional

from .models import CredentialRecord, UsageRecord


class DuplicateCredentialError(Exception):
    """Raised when a credential id is already registered."""


class InMemoryCredentialRepository:
    def __init__(self) -> None:
        self._credentials: Dict[bytes, CredentialRecord] = {}
        self._usage: List[UsageRecord] = []

    def add(self, record: CredentialRecord) -> None:
        """Persist a fully-built record atomically.

        The record is only inserted once every ceremony check has passed. A
        duplicate id raises and leaves storage untouched, so a failed or
        replayed registration never leaves a partial entry behind.
        """
        existing = self._credentials.get(record.credential_id)
        if existing is not None:
            raise DuplicateCredentialError(
                f"Credential {record.credential_id.hex()} is already registered"
            )
        self._credentials[record.credential_id] = record

    def get(self, credential_id: bytes) -> Optional[CredentialRecord]:
        return self._credentials.get(credential_id)

    def list_for_user(self, user_id: bytes) -> List[CredentialRecord]:
        return [
            record
            for record in self._credentials.values()
            if record.user_id == user_id and not record.revoked
        ]

    def all(self) -> List[CredentialRecord]:
        return list(self._credentials.values())

    def update_sign_count(self, credential_id: bytes, new_sign_count: int) -> None:
        record = self._credentials[credential_id]
        record.sign_count = new_sign_count
        record.usage_count += 1

    def record_usage(self, usage: UsageRecord) -> None:
        self._usage.append(usage)

    def usage_history(self) -> List[UsageRecord]:
        return list(self._usage)

    def reset(self) -> None:
        self._credentials.clear()
        self._usage.clear()

    def __len__(self) -> int:
        return len(self._credentials)

    def __contains__(self, credential_id: object) -> bool:
        return credential_id in self._credentials
