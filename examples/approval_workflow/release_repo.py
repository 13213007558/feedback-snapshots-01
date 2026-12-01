# Copyright 2026, TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build a local two-release TUF repository for the approval-gate demo.

The repository is fully signed with the low-level TUF Metadata API and is
served to clients through :class:`tuf.ngclient.dir_fetcher.DirectoryFetcher`
(no network socket).  The same trusted root key signs both releases, so the
two states are "two trusted release versions":

* release v1 delegates ``app/*.bin`` to role ``builder-a``;
* release v2 replaces that delegation with role ``builder-b``.

Target evolution:

* ``app/stable.bin`` has identical bytes in v1 and v2 (delegated role
  changes, content does not);
* ``app/versioned.bin`` keeps the same target path but its bytes change in
  v2 (same-name target content change);
* ``app/auto/agent.conf`` is a top-level target routed to direct updates
  (no approval required).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from securesystemslib.signer import CryptoSigner

from tuf.api.metadata import (
    SPECIFICATION_VERSION,
    DelegatedRole,
    Delegations,
    Metadata,
    MetaFile,
    Root,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)
from tuf.api.serialization.json import JSONSerializer
from tuf.approval import PublishPolicy, PublishRule

SPEC_VER = ".".join(SPECIFICATION_VERSION)

STABLE_PATH = "app/stable.bin"
VERSIONED_PATH = "app/versioned.bin"
AUTO_PATH = "app/auto/agent.conf"

STABLE_BYTES = (
    b"stable release artifact: identical bytes in trusted release v1 and v2\n"
    b"sha-bound content identity must survive a delegated-role change\n"
) * 3
VERSIONED_V1_BYTES = (
    b"versioned release artifact\n"
    b"this is trusted release v1 content for app/versioned.bin\n"
) * 3
VERSIONED_V2_BYTES = (
    b"versioned release artifact\n"
    b"this is trusted release v2 content for the SAME path app/versioned.bin\n"
    b"the bytes changed, so the v1 approval must not be reused\n"
) * 3
AUTO_BYTES = (
    b"auto-update agent configuration\n"
    b"ordinary updates without approval keep using the existing Updater API\n"
)
TAMPERED_BYTES = b"!!! replaced cache file: attacker-controlled bytes !!!\n" * 2

RELEASE_V1 = "release-v1"
RELEASE_V2 = "release-v2"


def _far_future(days: int = 365) -> datetime:
    """Return a naive-free UTC expiry far enough in the future for the demo."""
    return datetime.now(UTC).replace(microsecond=0) + timedelta(days=days)


class LocalReleaseRepo:
    """On-disk TUF repository with two publishable trusted releases."""

    def __init__(self, workdir: str | Path) -> None:
        self.workdir = Path(workdir)
        self.metadata_dir = self.workdir / "repo" / "metadata"
        self.targets_dir = self.workdir / "repo" / "targets"
        self.metadata_dir.mkdir(parents=True, exist_ok=True)
        self.targets_dir.mkdir(parents=True, exist_ok=True)
        self.serializer = JSONSerializer(compact=False)

        self.root_signer = CryptoSigner.generate_ed25519()
        self.targets_signer = CryptoSigner.generate_ed25519()
        self.snapshot_signer = CryptoSigner.generate_ed25519()
        self.timestamp_signer = CryptoSigner.generate_ed25519()
        self.builder_a_signer = CryptoSigner.generate_ed25519()
        self.builder_b_signer = CryptoSigner.generate_ed25519()

        self.root_metadata = Metadata(Root(expires=_far_future(365)))
        self.root_metadata.signed.consistent_snapshot = True
        self.root_metadata.signed.add_key(self.root_signer.public_key, "root")
        for role_name, signer in (
            ("targets", self.targets_signer),
            ("snapshot", self.snapshot_signer),
            ("timestamp", self.timestamp_signer),
        ):
            self.root_metadata.signed.add_key(signer.public_key, role_name)
        self.root_metadata.sign(self.root_signer)
        self.root_bytes = self.root_metadata.to_bytes(self.serializer)
        self._write_metadata_bytes("1.root.json", self.root_bytes)

        self.published_versions: list[str] = []

    @property
    def metadata_base_url(self) -> str:
        """file:// base URL for metadata downloads."""
        return self.metadata_dir.as_uri() + "/"

    @property
    def target_base_url(self) -> str:
        """file:// base URL for target downloads."""
        return self.targets_dir.as_uri() + "/"

    def publish_v1(self) -> None:
        """Publish trusted release v1: delegation to ``builder-a``."""
        self._write_target(STABLE_PATH, STABLE_BYTES)
        self._write_target(VERSIONED_PATH, VERSIONED_V1_BYTES)
        self._write_target(AUTO_PATH, AUTO_BYTES)

        builder_a_targets = Targets(
            version=1,
            spec_version=SPEC_VER,
            expires=_far_future(30),
            targets={
                STABLE_PATH: TargetFile.from_data(STABLE_PATH, STABLE_BYTES),
                VERSIONED_PATH: TargetFile.from_data(
                    VERSIONED_PATH, VERSIONED_V1_BYTES
                ),
            },
        )
        builder_a_md = Metadata(builder_a_targets)
        builder_a_md.sign(self.builder_a_signer)
        self._write_versioned_metadata("builder-a", builder_a_md)

        targets = Targets(
            version=1,
            spec_version=SPEC_VER,
            expires=_far_future(365),
            targets={
                AUTO_PATH: TargetFile.from_data(AUTO_PATH, AUTO_BYTES),
            },
            delegations=Delegations(
                keys={
                    self.builder_a_signer.public_key.keyid: (
                        self.builder_a_signer.public_key
                    )
                },
                roles={
                    "builder-a": DelegatedRole(
                        name="builder-a",
                        keyids=[self.builder_a_signer.public_key.keyid],
                        threshold=1,
                        terminating=True,
                        paths=["app/*.bin"],
                    ),
                },
            ),
        )
        targets_md = Metadata(targets)
        targets_md.sign(self.targets_signer)
        self._write_versioned_metadata("targets", targets_md)

        snapshot = Snapshot(
            version=1,
            spec_version=SPEC_VER,
            expires=_far_future(30),
            meta={
                "targets.json": MetaFile(version=1),
                "builder-a.json": MetaFile(version=1),
            },
        )
        snapshot_md = Metadata(snapshot)
        snapshot_md.sign(self.snapshot_signer)
        self._write_versioned_metadata("snapshot", snapshot_md)

        timestamp = Timestamp(
            version=1, spec_version=SPEC_VER, expires=_far_future(7)
        )
        timestamp.snapshot_meta = MetaFile(version=1)
        timestamp_md = Metadata(timestamp)
        timestamp_md.sign(self.timestamp_signer)
        self._write_metadata_bytes(
            "timestamp.json", timestamp_md.to_bytes(self.serializer)
        )

        self.published_versions.append(RELEASE_V1)

    def publish_v2(self) -> None:
        """Publish trusted release v2: role swap to ``builder-b`` + content change."""
        # stable.bin: identical bytes (delegation role changes only)
        self._write_target(STABLE_PATH, STABLE_BYTES)
        # versioned.bin: same path, different bytes
        self._write_target(VERSIONED_PATH, VERSIONED_V2_BYTES)
        # auto config unchanged
        self._write_target(AUTO_PATH, AUTO_BYTES)

        builder_b_targets = Targets(
            version=1,
            spec_version=SPEC_VER,
            expires=_far_future(30),
            targets={
                STABLE_PATH: TargetFile.from_data(STABLE_PATH, STABLE_BYTES),
                VERSIONED_PATH: TargetFile.from_data(
                    VERSIONED_PATH, VERSIONED_V2_BYTES
                ),
            },
        )
        builder_b_md = Metadata(builder_b_targets)
        builder_b_md.sign(self.builder_b_signer)
        self._write_versioned_metadata("builder-b", builder_b_md)

        targets = Targets(
            version=2,
            spec_version=SPEC_VER,
            expires=_far_future(365),
            targets={
                AUTO_PATH: TargetFile.from_data(AUTO_PATH, AUTO_BYTES),
            },
            delegations=Delegations(
                keys={
                    self.builder_b_signer.public_key.keyid: (
                        self.builder_b_signer.public_key
                    )
                },
                roles={
                    "builder-b": DelegatedRole(
                        name="builder-b",
                        keyids=[self.builder_b_signer.public_key.keyid],
                        threshold=1,
                        terminating=True,
                        paths=["app/*.bin"],
                    ),
                },
            ),
        )
        targets_md = Metadata(targets)
        targets_md.sign(self.targets_signer)
        self._write_versioned_metadata("targets", targets_md)

        snapshot = Snapshot(
            version=2,
            spec_version=SPEC_VER,
            expires=_far_future(30),
            meta={
                "targets.json": MetaFile(version=2),
                "builder-b.json": MetaFile(version=1),
            },
        )
        snapshot_md = Metadata(snapshot)
        snapshot_md.sign(self.snapshot_signer)
        self._write_versioned_metadata("snapshot", snapshot_md)

        timestamp = Timestamp(
            version=2, spec_version=SPEC_VER, expires=_far_future(7)
        )
        timestamp.snapshot_meta = MetaFile(version=2)
        timestamp_md = Metadata(timestamp)
        timestamp_md.sign(self.timestamp_signer)
        self._write_metadata_bytes(
            "timestamp.json", timestamp_md.to_bytes(self.serializer)
        )

        self.published_versions.append(RELEASE_V2)

    def target_path(self, relative_path: str) -> Path:
        """Return the on-disk path of a published target file."""
        return self.targets_dir / relative_path

    def _write_target(self, relative_path: str, data: bytes) -> Path:
        destination = self.targets_dir / relative_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        return destination

    def _write_versioned_metadata(
        self, role_name: str, metadata: Metadata
    ) -> Path:
        filename = f"{metadata.signed.version}.{role_name}.json"
        return self._write_metadata_bytes(
            filename, metadata.to_bytes(self.serializer)
        )

    def _write_metadata_bytes(self, filename: str, data: bytes) -> Path:
        path = self.metadata_dir / filename
        path.write_bytes(data)
        return path


def default_policy() -> PublishPolicy:
    """Return the demo publishing policy with approval-gated ``app/*.bin``."""
    return PublishPolicy(
        version=1,
        rules=[
            PublishRule(
                id="release-bin-approval",
                version=1,
                patterns=("app/*.bin",),
                requires_approval=True,
                description="Release binaries under app/*.bin require deployment approval",
            ),
            PublishRule(
                id="auto-config-direct",
                version=1,
                patterns=("app/auto/*",),
                requires_approval=False,
                description="Auto configuration updates use the existing Updater path",
            ),
        ],
    )
