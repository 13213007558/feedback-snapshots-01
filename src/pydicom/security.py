# Copyright 2008-2025 pydicom authors. See LICENSE file for details.
"""Data classification levels for DICOM objects and their derived copies.

Imaging pipelines commonly decode, re-encode or otherwise reformat pixel data
before handing a derived object to another party. The transfer syntax, the SOP
Instance UID and other metadata change during that process, but the protection
level of the content must not: a derived object starts at the classification
level of the object it was derived from and may only be assigned a lower level
when the application explicitly approves that particular derived object.

This module provides the pieces needed to make that guarantee:

* :data:`LEVEL_TAG` is the private element used to record the level inside the
  dataset. :data:`LEVEL_PROVENANCE_TAG` records where the level came from and
  which approval (if any) changed it.
* :class:`LevelPolicy` defines the ordering of level labels, from the least to
  the most protected.
* :class:`ReleaseApproval` is an application-issued approval to release one
  derived object at `target` level. It carries the approver, an optional
  reference and an optional binding to a specific SOP Instance UID.
* :class:`LevelRecord` is the in-memory record of the level of a dataset. The
  record and the encoded file are kept consistent when the dataset is written.

The :func:`~pydicom.pixels.utils.compress`,
:func:`~pydicom.pixels.utils.decompress` and
:func:`~pydicom.pixels.utils.set_pixel_data` functions (and the matching
:class:`~pydicom.dataset.Dataset` methods) accept an `approval` keyword
parameter. Without an approval the input level is carried over unchanged; with
an approval the derived object is assigned the approved level and the approval
is bound to its SOP Instance UID.

.. warning::

    The approval is an application-level decision. This module records and
    enforces that decision within the process, but it cannot authenticate a
    caller: code running in the same process can always construct a dataset by
    other means. Treat :class:`ReleaseApproval` like any other authorization
    token and only create it after the application has approved the release.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
import json
from typing import Any, TYPE_CHECKING

from pydicom.tag import BaseTag, Tag

if TYPE_CHECKING:  # pragma: no cover
    from pydicom.dataset import Dataset


LEVEL_TAG: BaseTag = Tag(0x0011, 0x1001)
"""Private element (0011,1001) holding the data classification level."""

LEVEL_PROVENANCE_TAG: BaseTag = Tag(0x0011, 0x1002)
"""Private element (0011,1002) holding the level provenance record."""

LEVEL_CREATOR_TAG: BaseTag = Tag(0x0011, 0x0010)
"""Private creator element (0011,0010) for the level block."""

LEVEL_CREATOR = "PYDICOM DATA LEVEL"
"""Private creator value used for :data:`LEVEL_TAG` when none is present."""

DEFAULT_LEVELS = ("PUBLIC", "INTERNAL", "RESTRICTED", "SECRET")
"""The default level labels ordered from least to most protected."""


class LevelError(Exception):
    """Base exception for data classification level errors."""


class LevelPolicyError(LevelError):
    """Raised when a level cannot be interpreted using the active policy."""


class LevelApprovalError(LevelError):
    """Raised when a release approval is missing or not valid for an object."""


def normalize_level(value: str) -> str:
    """Return `value` with surrounding whitespace removed."""
    return str(value).strip()


@dataclass(frozen=True)
class LevelPolicy:
    """The ordered levels used to decide what counts as a downgrade.

    Parameters
    ----------
    levels : tuple[str, ...], optional
        Level labels ordered from least protected to most protected. Labels
        are compared case-insensitively and stored normalized to upper case.
        A dataset may use a label that isn't in `levels`; such a label is
        treated as unknown and it cannot be compared with the other labels.
    """

    levels: tuple[str, ...] = DEFAULT_LEVELS

    def __post_init__(self) -> None:
        normalized = tuple(str(x).strip().upper() for x in self.levels)
        if not normalized or any(not x for x in normalized):
            raise ValueError("'levels' must contain at least one non-empty label")
        if len(set(normalized)) != len(normalized):
            raise ValueError("'levels' contains duplicate labels")
        object.__setattr__(self, "levels", normalized)

    def normalize(self, level: str) -> str:
        """Return the canonical form of `level` under this policy."""
        value = normalize_level(level)
        if value.upper() in self.levels:
            return value.upper()
        return value

    def rank(self, level: str) -> int | None:
        """Return the position of `level`, or ``None`` if it is unknown."""
        try:
            return self.levels.index(self.normalize(level).upper())
        except ValueError:
            return None

    def is_valid(self, level: str) -> bool:
        """Return ``True`` if `level` is one of the policy's labels."""
        return self.rank(level) is not None

    def is_downgrade(self, current: str, target: str) -> bool | None:
        """Return ``True`` if `target` is less protected than `current`.

        Returns ``None`` when either label is unknown to the policy, in which
        case the caller cannot infer an ordering and should require an
        explicit approval.
        """
        current_rank = self.rank(current)
        target_rank = self.rank(target)
        if current_rank is None or target_rank is None:
            return None
        return target_rank < current_rank


DEFAULT_POLICY = LevelPolicy()
"""The default :class:`LevelPolicy`."""


@dataclass(frozen=True)
class ReleaseApproval:
    """An application approval to release a derived object at a new level.

    Parameters
    ----------
    target : str
        The classification level approved for the derived object.
    approver : str
        The application or person that approved the release. Required.
    reference : str, optional
        An application reference for the approval, such as a ticket or audit
        record identifier.
    current : str, optional
        The level of the input the approval applies to. When given, the
        approval is rejected unless it matches the input's recorded level.
    sop_instance_uid : str, optional
        If given, the approval is bound to this SOP Instance UID and cannot be
        applied to any other derived object. When omitted, the approval is
        bound to the derived object's SOP Instance UID when it is applied.
    """

    target: str
    approver: str
    reference: str = ""
    current: str | None = None
    sop_instance_uid: str | None = None

    def __post_init__(self) -> None:
        if not normalize_level(self.target):
            raise ValueError("'target' must be a non-empty level label")
        if not normalize_level(self.approver):
            raise ValueError("'approver' must identify who approved the release")
        if self.sop_instance_uid is not None:
            uid = normalize_level(self.sop_instance_uid)
            if not uid:
                raise ValueError("'sop_instance_uid' must not be empty")
            object.__setattr__(self, "sop_instance_uid", uid)

    def bind(self, sop_instance_uid: str | None) -> "ReleaseApproval":
        """Return a copy of the approval bound to `sop_instance_uid`."""
        return replace(self, sop_instance_uid=sop_instance_uid)


@dataclass(frozen=True)
class LevelRecord:
    """The classification record of a dataset and its derivation history.

    Parameters
    ----------
    level : str or None
        The level of the object as it currently exists.
    source_level : str or None
        The level of the immediate input the object was derived from.
    origin_level : str or None
        The earliest level known for this derivation chain.
    tag : pydicom.tag.BaseTag
        The element holding the level.
    approval : ReleaseApproval or None
        The approval applied to the most recent derivation, if any.
    source_instance_uid : str or None
        The SOP Instance UID of the immediate input.
    instance_uid : str or None
        The SOP Instance UID of the object this record describes.
    """

    level: str | None
    source_level: str | None
    origin_level: str | None = None
    tag: BaseTag = LEVEL_TAG
    approval: ReleaseApproval | None = None
    source_instance_uid: str | None = None
    instance_uid: str | None = None

    def __post_init__(self) -> None:
        for name in ("level", "source_level", "origin_level"):
            value = getattr(self, name)
            if value is not None:
                object.__setattr__(self, name, normalize_level(value))
        object.__setattr__(self, "tag", Tag(self.tag))

    @classmethod
    def from_dataset(
        cls, ds: "Dataset", tag: BaseTag | int = LEVEL_TAG
    ) -> "LevelRecord | None":
        """Return the record stored in `ds`, or ``None`` if it has no level."""
        tag = Tag(tag)
        elem = ds.get(tag)
        if elem is None or elem.is_empty:
            return None

        value = elem.value
        if isinstance(value, bytes):
            value = value.decode("ascii", errors="replace")

        uid = ds.get("SOPInstanceUID")
        uid = str(uid) if uid else None
        level = normalize_level(value)

        source_level = level
        origin_level = level
        approval: ReleaseApproval | None = None
        source_uid = uid
        instance_uid = uid

        provenance = cls._read_provenance(ds, level)
        if provenance is not None:
            source_level = provenance.get("source_level") or level
            origin_level = provenance.get("origin_level") or level
            source_uid = provenance.get("source_instance_uid", uid)
            instance_uid = provenance.get("instance_uid", uid)
            approver = provenance.get("approver")
            if approver:
                approval = ReleaseApproval(
                    target=level,
                    approver=str(approver),
                    reference=str(provenance.get("approval_reference") or ""),
                    sop_instance_uid=provenance.get("approved_instance_uid"),
                )

        return cls(
            level=level,
            source_level=source_level,
            origin_level=origin_level,
            tag=tag,
            approval=approval,
            source_instance_uid=source_uid,
            instance_uid=instance_uid,
        )

    @staticmethod
    def _read_provenance(ds: "Dataset", level: str) -> dict[str, Any] | None:
        """Return the stored provenance if it agrees with `level`."""
        elem = ds.get(LEVEL_PROVENANCE_TAG)
        if elem is None or elem.is_empty:
            return None

        value = elem.value
        if isinstance(value, bytes):
            value = value.decode("utf-8", errors="replace")
        try:
            data = json.loads(value)
        except (TypeError, ValueError):
            return None
        if not isinstance(data, dict):
            return None

        stored = data.get("level")
        if stored is None or normalize_level(stored).upper() != normalize_level(
            level
        ).upper():
            return None

        return data

    def derived(
        self,
        *,
        instance_uid: str | None,
        approval: ReleaseApproval | None = None,
        policy: LevelPolicy = DEFAULT_POLICY,
    ) -> "LevelRecord":
        """Return the record for an object derived from this one.

        Without `approval` the level is carried over unchanged. With an
        approval the derived object is assigned the approved target level; the
        approval is validated against the current record and bound to
        `instance_uid`.
        """
        source_level = self.level
        origin_level = (
            self.origin_level if self.origin_level is not None else self.level
        )

        if approval is None:
            # Only a changed UID starts a new link in the chain; an in-place
            #   derivation that keeps the UID keeps the same source.
            if instance_uid is None or instance_uid == self.instance_uid:
                source_uid = self.source_instance_uid
            else:
                source_uid = self.instance_uid

            return replace(
                self,
                source_level=source_level,
                origin_level=origin_level,
                source_instance_uid=source_uid,
                instance_uid=instance_uid,
            )

        if self.level is None:
            raise LevelApprovalError(
                "Unable to apply a release approval: the source object has no "
                "recorded classification level"
            )

        if approval.current is not None:
            if policy.normalize(approval.current) != policy.normalize(self.level):
                raise LevelApprovalError(
                    "The release approval is for level "
                    f"'{policy.normalize(approval.current)}' but the source object "
                    f"has level '{self.level}'"
                )

        target = policy.normalize(approval.target)
        changing = policy.normalize(self.level) != target
        if (
            changing
            and instance_uid is not None
            and instance_uid == self.source_instance_uid
        ):
            raise LevelApprovalError(
                "A derived object released at a different classification level "
                "must have a new SOP Instance UID; the object still uses the "
                f"input's UID '{instance_uid}'"
            )

        if approval.sop_instance_uid is not None:
            if instance_uid is None or str(approval.sop_instance_uid) != str(
                instance_uid
            ):
                raise LevelApprovalError(
                    "The release approval is bound to SOP Instance UID "
                    f"'{approval.sop_instance_uid}', which is not the derived "
                    f"object's UID '{instance_uid}'"
                )
            bound = approval
        else:
            bound = approval.bind(instance_uid)

        if instance_uid is None or instance_uid == self.instance_uid:
            source_uid = self.source_instance_uid
        else:
            source_uid = self.instance_uid

        return replace(
            self,
            level=target,
            source_level=source_level,
            origin_level=origin_level,
            approval=bound,
            source_instance_uid=source_uid,
            instance_uid=instance_uid,
        )

    def to_provenance(self) -> dict[str, Any]:
        """Return a JSON-serializable description of the record."""
        approval = self.approval
        return {
            "level": self.level,
            "source_level": self.source_level,
            "origin_level": self.origin_level,
            "source_instance_uid": self.source_instance_uid,
            "instance_uid": self.instance_uid,
            "approver": approval.approver if approval else None,
            "approval_reference": approval.reference if approval else None,
            "approved_instance_uid": (
                approval.sop_instance_uid if approval else None
            ),
        }


def _ensure_creator(ds: "Dataset") -> None:
    if LEVEL_CREATOR_TAG not in ds:
        ds.add_new(LEVEL_CREATOR_TAG, "LO", LEVEL_CREATOR)


def _write_record(ds: "Dataset", record: LevelRecord) -> None:
    """Store `record` in `ds`, keeping the level and provenance consistent."""
    if record.level is None:
        if record.tag in ds:
            del ds[record.tag]
    else:
        ds.add_new(record.tag, "LO", record.level)

    # Provenance is written when the level actually changed or an approval
    #   applies, so a recipient can audit where the delivered level came from.
    #   An untouched provenance element is left as-is to avoid losing history
    #   that was read from the file.
    derived = (
        record.instance_uid is not None
        and record.source_instance_uid is not None
        and record.instance_uid != record.source_instance_uid
    )
    has_history = (
        record.approval is not None
        or record.origin_level != record.level
        or record.source_level != record.level
        or derived
    )
    if has_history:
        ds.add_new(
            LEVEL_PROVENANCE_TAG,
            "UT",
            json.dumps(record.to_provenance(), sort_keys=True),
        )

    _ensure_creator(ds)


def get_level(ds: "Dataset", tag: BaseTag | int = LEVEL_TAG) -> str | None:
    """Return the recorded classification level of `ds`, if any."""
    record = get_level_record(ds, tag=tag)
    return record.level if record is not None else None


def get_level_record(
    ds: "Dataset", tag: BaseTag | int = LEVEL_TAG
) -> LevelRecord | None:
    """Return the :class:`LevelRecord` for `ds`, adopting the stored element.

    The record is cached on the dataset, so later changes to the element
    without an approval do not silently change the recorded level.
    """
    tag = Tag(tag)
    record: LevelRecord | None = ds.__dict__.get("_level_record")
    if record is not None and record.tag != tag:
        # A different level element was requested, re-read it
        record = None

    if record is None:
        record = LevelRecord.from_dataset(ds, tag=tag)
        if record is not None:
            ds.__dict__["_level_record"] = record

    return record


def apply_derived_record(
    ds: "Dataset",
    *,
    approval: ReleaseApproval | None = None,
    policy: LevelPolicy = DEFAULT_POLICY,
    tag: BaseTag | int | None = None,
) -> LevelRecord | None:
    """Record that `ds` has been derived and update its stored level.

    Call this after pixel data or object identifiers have been changed. If the
    dataset has no recorded level there is nothing to carry over; passing an
    approval in that case raises :class:`LevelApprovalError` because the
    application would otherwise assume a protection that isn't recorded.

    Returns the new record, or ``None`` if the dataset had no level.
    """
    record = get_level_record(ds, tag=tag if tag is not None else LEVEL_TAG)
    if record is None:
        if approval is not None:
            raise LevelApprovalError(
                "Unable to apply a release approval: the source object has no "
                "recorded classification level"
            )
        return None

    uid = ds.get("SOPInstanceUID")
    uid = str(uid) if uid else None
    derived = record.derived(instance_uid=uid, approval=approval, policy=policy)
    _write_record(ds, derived)
    ds.__dict__["_level_record"] = derived

    return derived


def assign_level(
    ds: "Dataset",
    level: str,
    *,
    tag: BaseTag | int = LEVEL_TAG,
    policy: LevelPolicy = DEFAULT_POLICY,
) -> LevelRecord:
    """Set the initial classification level of a newly created `ds`.

    This is for objects that do not yet have a level (for example a synthetic
    input created by the application). Changing the level of an object that
    already has one is a release decision and must go through an
    :class:`ReleaseApproval` with :func:`apply_derived_record`.
    """
    current = get_level_record(ds, tag=tag)
    normalized = policy.normalize(level)
    if not normalized:
        raise LevelPolicyError("The classification level must not be empty")

    if current is not None and current.level is not None:
        if policy.normalize(current.level) != normalized:
            raise LevelPolicyError(
                f"The dataset already has classification level '{current.level}'; "
                "changing it requires a release approval"
            )
        return current

    uid = ds.get("SOPInstanceUID")
    uid = str(uid) if uid else None
    record = LevelRecord(
        level=normalized,
        source_level=normalized,
        origin_level=normalized,
        tag=Tag(tag),
        source_instance_uid=uid,
        instance_uid=uid,
    )
    _write_record(ds, record)
    ds.__dict__["_level_record"] = record

    return record


def set_level(
    ds: "Dataset",
    level: str,
    *,
    tag: BaseTag | int = LEVEL_TAG,
    policy: LevelPolicy = DEFAULT_POLICY,
) -> LevelRecord:
    """Alias of :func:`assign_level` for setting an object's initial level."""
    return assign_level(ds, level, tag=tag, policy=policy)


def validate_approval(
    ds: "Dataset",
    approval: ReleaseApproval | None,
    *,
    policy: LevelPolicy = DEFAULT_POLICY,
    tag: BaseTag | int = LEVEL_TAG,
) -> LevelRecord | None:
    """Check that `approval` can be applied to `ds` before changing anything.

    Returns the current record. Raises :class:`LevelApprovalError` if the
    approval cannot apply. An approval bound to a SOP Instance UID only applies
    to a dataset that already has that UID.
    """
    record = get_level_record(ds, tag=tag)
    if approval is None:
        return record

    if record is None or record.level is None:
        raise LevelApprovalError(
            "Unable to apply a release approval: the source object has no "
            "recorded classification level"
        )

    if approval.current is not None:
        if policy.normalize(approval.current) != policy.normalize(record.level):
            raise LevelApprovalError(
                "The release approval is for level "
                f"'{policy.normalize(approval.current)}' but the source object "
                f"has level '{record.level}'"
            )

    if approval.sop_instance_uid is not None:
        uid = ds.get("SOPInstanceUID")
        uid = str(uid) if uid else None
        if uid != approval.sop_instance_uid:
            raise LevelApprovalError(
                "The release approval is bound to SOP Instance UID "
                f"'{approval.sop_instance_uid}', which is not the dataset's "
                f"SOP Instance UID '{uid}'"
            )

    return record


def changes_level(
    ds: "Dataset",
    approval: ReleaseApproval | None,
    *,
    policy: LevelPolicy = DEFAULT_POLICY,
    tag: BaseTag | int = LEVEL_TAG,
) -> bool:
    """Return ``True`` if `approval` assigns a different level than `ds` has."""
    if approval is None:
        return False

    record = get_level_record(ds, tag=tag)
    if record is None or record.level is None:
        return False

    return policy.normalize(record.level) != policy.normalize(approval.target)


def snapshot_level(
    ds: "Dataset",
) -> tuple[dict[BaseTag, Any], Any, BaseTag]:
    """Return an opaque snapshot of `ds`'s level elements and record.

    Use with :func:`restore_level` to roll back the level state if a
    derivation fails partway through, so the input remains usable for a retry.
    """
    record = get_level_record(ds)
    tag = record.tag if record is not None else LEVEL_TAG

    return _snapshot(ds, tag)


def restore_level(
    ds: "Dataset", snapshot: tuple[dict[BaseTag, Any], Any, BaseTag]
) -> None:
    """Restore `ds`'s level elements and record from `snapshot`."""
    _restore(ds, snapshot)


_PENDING_APPROVALS: list[ReleaseApproval] = []


def approve_release(
    approval: ReleaseApproval | None = None,
    *,
    target: str | None = None,
    approver: str | None = None,
    reference: str = "",
    current: str | None = None,
    sop_instance_uid: str | None = None,
) -> ReleaseApproval:
    """Register an application approval for the next derived object.

    This is a convenience for applications that approve a release at a well
    defined point but call the derivation API elsewhere. The approval applies
    to the next derived object created through
    :func:`~pydicom.pixels.utils.compress`,
    :func:`~pydicom.pixels.utils.decompress`,
    :func:`~pydicom.pixels.utils.set_pixel_data` or a file write, and is then
    consumed so that it cannot leak into a later object.

    Prefer passing `approval` explicitly to the call that performs the
    derivation; this registry is for code that cannot do so.

    Parameters
    ----------
    approval : ReleaseApproval, optional
        A ready-made approval. If not given, the keyword parameters are used
        to build one.
    target, approver, reference, current, sop_instance_uid
        See :class:`ReleaseApproval`.

    Returns
    -------
    ReleaseApproval
        The approval that was registered.
    """
    if approval is None:
        if target is None or approver is None:
            raise TypeError(
                "approve_release() requires either 'approval' or both 'target' "
                "and 'approver'"
            )
        approval = ReleaseApproval(
            target=target,
            approver=approver,
            reference=reference,
            current=current,
            sop_instance_uid=sop_instance_uid,
        )

    _PENDING_APPROVALS.append(approval)
    return approval


def clear_pending_approvals() -> None:
    """Discard any approvals registered with :func:`approve_release`."""
    _PENDING_APPROVALS.clear()


def take_pending_approval() -> ReleaseApproval | None:
    """Return and consume the most recently registered approval, if any."""
    if not _PENDING_APPROVALS:
        return None
    return _PENDING_APPROVALS.pop()


def resolve_approval(approval: ReleaseApproval | None) -> ReleaseApproval | None:
    """Return `approval` or, if ``None``, consume a registered approval."""
    if approval is not None:
        return approval
    return take_pending_approval()


@contextmanager
def released(
    approval: ReleaseApproval | None = None,
    *,
    target: str | None = None,
    approver: str | None = None,
    reference: str = "",
    current: str | None = None,
    sop_instance_uid: str | None = None,
) -> Iterator[ReleaseApproval]:
    """Register an approval for the duration of a ``with`` block.

    The approval applies to the next derived object created inside the block.
    Any approval still pending when the block exits is discarded.
    """
    approval = approve_release(
        approval,
        target=target,
        approver=approver,
        reference=reference,
        current=current,
        sop_instance_uid=sop_instance_uid,
    )
    try:
        yield approval
    finally:
        for index in range(len(_PENDING_APPROVALS) - 1, -1, -1):
            if _PENDING_APPROVALS[index] is approval:
                del _PENDING_APPROVALS[index]
                break


def check_stored_level(ds: "Dataset", record: LevelRecord | None) -> None:
    """Ensure the stored level element still agrees with `record`.

    Raises :class:`LevelPolicyError` if the element was changed directly,
    which would make the file and the record disagree.
    """
    if record is None:
        return

    elem = ds.get(record.tag)
    if elem is None:
        return

    stored = elem.value
    if isinstance(stored, bytes):
        stored = stored.decode("ascii", errors="replace")
    stored = normalize_level(stored).upper()
    expected = normalize_level(record.level or "").upper()
    if stored != expected:
        raise LevelPolicyError(
            f"The stored classification level '{stored}' does not match the "
            f"dataset's recorded level '{record.level}'. Change the level with "
            "a ReleaseApproval instead of editing the element directly"
        )


def _snapshot(
    ds: "Dataset", level_tag: BaseTag = LEVEL_TAG
) -> tuple[dict[BaseTag, Any], Any, BaseTag]:
    tags = (level_tag, LEVEL_PROVENANCE_TAG, LEVEL_CREATOR_TAG)
    elements = {tag: ds[tag] for tag in tags if tag in ds}
    return elements, ds.__dict__.get("_level_record"), level_tag


def _restore(
    ds: "Dataset", snapshot: tuple[dict[BaseTag, Any], Any, BaseTag]
) -> None:
    elements, record, level_tag = snapshot
    for tag in (level_tag, LEVEL_PROVENANCE_TAG, LEVEL_CREATOR_TAG):
        if tag in elements:
            ds[tag] = elements[tag]
        elif tag in ds:
            del ds[tag]

    if record is None:
        ds.__dict__.pop("_level_record", None)
    else:
        ds.__dict__["_level_record"] = record


@contextmanager
def level_for_write(
    ds: "Dataset",
    approval: ReleaseApproval | None = None,
    *,
    policy: LevelPolicy = DEFAULT_POLICY,
) -> Iterator[LevelRecord | None]:
    """Keep the dataset's level record and encoded file consistent.

    The stored level element and provenance are updated for the duration of
    the write. If the write raises, the dataset is restored so a failed
    delivery leaves both the in-memory object and the input usable for a
    retry. On success the new record stays attached to `ds`.

    If `approval` isn't given then an approval registered with
    :func:`approve_release` is consumed for this write, if any.
    """
    approval = resolve_approval(approval)
    record = get_level_record(ds)
    if record is None:
        if approval is not None:
            raise LevelApprovalError(
                "Unable to apply a release approval: the source object has no "
                "recorded classification level"
            )
        yield None
        return

    check_stored_level(ds, record)

    # A plain re-write of the same object has nothing new to record. If the
    #   UID has changed (for example a derivation that reassigned it in place)
    #   then the record needs to catch up to the delivered object.
    uid = ds.get("SOPInstanceUID")
    uid = str(uid) if uid else None
    if approval is None and record.instance_uid == uid:
        yield record
        return

    candidate = record.derived(instance_uid=uid, approval=approval, policy=policy)
    snapshot = _snapshot(ds, record.tag)
    _write_record(ds, candidate)

    try:
        yield candidate
    except BaseException:
        _restore(ds, snapshot)
        raise
    else:
        ds.__dict__["_level_record"] = candidate
