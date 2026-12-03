# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

"""
Generate deterministic candidate orderings for offline wheel mirrors.

A release pipeline that publishes wheel mirror images for several target
interpreters (for example a regular CPython and a free-threaded CPython) has
two independent pieces of evidence for every wheel artifact:

1. The *real compatibility tags encoded in the wheel filename*, parsed with
   :func:`packaging.utils.parse_wheel_filename`. A worker node additionally
   supplies its own ordered list of compatible tag strings; that list is the
   target's tag preference order (best match first). Membership in the list
   only proves ABI/platform compatibility -- it says nothing about the Python
   version the artifact was built for.
2. The artifact's *own Core Metadata* (the ``METADATA`` file inside the
   wheel), in particular its ``Requires-Python`` constraint, evaluated
   against the target interpreter version with
   :class:`packaging.specifiers.SpecifierSet`.

Each caller-supplied :class:`MirrorArtifact` pairs a stable artifact
identifier (two different builds may share one filename) with its filename and
whatever metadata is currently available. :func:`rank_mirror_candidates` joins
the tag path and the metadata path on that single entity and returns a
:class:`MirrorOrdering`: eligible artifacts sorted by the target's tag
preference (with a deterministic tie-break), plus every rejected artifact
with a machine-readable reason. The result is independent of the order in
which artifacts were supplied.

.. versionadded:: 26.4
"""

from __future__ import annotations

__lazy_modules__ = {
    "dataclasses",
    "enum",
    f"{__spec__.parent}.errors",
    f"{__spec__.parent}.metadata",
    f"{__spec__.parent}.specifiers",
    f"{__spec__.parent}.tags",
    f"{__spec__.parent}.utils",
    f"{__spec__.parent}.version",
}

import enum
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from .errors import ExceptionGroup
from .metadata import InvalidMetadata, Metadata
from .specifiers import SpecifierSet
from .tags import Tag, compatible_tags, cpython_tags, parse_tag
from .utils import InvalidWheelFilename, parse_wheel_filename
from .version import Version

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

__all__ = [
    "MetadataInput",
    "MetadataState",
    "MirrorArtifact",
    "MirrorCandidate",
    "MirrorOrdering",
    "MirrorTarget",
    "RejectionReason",
    "cpython_mirror_tag_order",
    "rank_mirror_candidates",
]


class MetadataState(str, enum.Enum):
    """
    The state of an artifact's Core Metadata with respect to version
    constraints.

    The three pipeline-visible states from the task specification are
    :attr:`UNCONSTRAINED` (valid metadata without ``Requires-Python``),
    :attr:`PENDING` (metadata has not been obtained yet) and
    :attr:`CONSTRAINED` with :attr:`MirrorCandidate.python_compatible` set to
    ``False`` (confirmed incompatible metadata). :attr:`INVALID` covers
    metadata that was supplied but could not be parsed or validated.
    """

    CONSTRAINED = "constrained"
    """Valid Core Metadata that declares a ``Requires-Python`` constraint."""

    UNCONSTRAINED = "unconstrained"
    """Valid Core Metadata that declares no ``Requires-Python`` constraint."""

    PENDING = "pending"
    """No Core Metadata has been supplied yet (it may be fetched later)."""

    INVALID = "invalid"
    """Core Metadata was supplied but could not be parsed or validated."""


class RejectionReason(str, enum.Enum):
    """Machine-readable reasons why an artifact is not eligible for a target."""

    INVALID_WHEEL_FILENAME = "invalid_wheel_filename"
    """The filename cannot be parsed as a PEP 427 wheel filename."""

    TAG_NOT_COMPATIBLE = "tag_not_compatible"
    """None of the filename's real tags occurs in the target's tag order."""

    REQUIRES_PYTHON_INCOMPATIBLE = "requires_python_incompatible"
    """The artifact's own ``Requires-Python`` excludes the target version."""

    METADATA_PENDING = "metadata_pending"
    """The artifact's Core Metadata has not been obtained yet."""

    METADATA_INVALID = "metadata_invalid"
    """The artifact's Core Metadata could not be parsed or validated."""


#: The metadata accepted for a :class:`MirrorArtifact`.
#:
#: * ``None`` means the metadata is not available yet (``pending``).
#: * :class:`~packaging.metadata.Metadata` is parsed Core Metadata.
#: * ``bytes``/``str`` are raw Core Metadata (RFC 822 headers, e.g. the
#:   contents of ``*.dist-info/METADATA``) and are parsed with
#:   :meth:`~packaging.metadata.Metadata.from_email`.
#: * :class:`~packaging.specifiers.SpecifierSet` is an already extracted
#:   ``Requires-Python`` constraint.
MetadataInput = Metadata | SpecifierSet | bytes | str | None


def _coerce_version(value: Version | str | Sequence[int]) -> Version:
    """Normalize a version descriptor (``Version``, string or int sequence)."""
    if isinstance(value, Version):
        return value
    if isinstance(value, str):
        return Version(value)
    return Version(".".join(str(part) for part in value))


def cpython_mirror_tag_order(
    python_version: Version | str | Sequence[int],
    *,
    free_threaded: bool = False,
    platforms: Sequence[str] | None = None,
) -> tuple[Tag, ...]:
    """
    Expand the ordered compatible tags for a *frozen* CPython mirror target.

    This is the target-side counterpart of :func:`packaging.tags.sys_tags`:
    it uses :func:`packaging.tags.cpython_tags` followed by
    :func:`packaging.tags.compatible_tags`, so the first tag is the most
    specific ABI/platform match and the pure-Python ``py*-none-any`` tags come
    last. Unlike :func:`packaging.tags.sys_tags`, the interpreter version and
    threading flavor are explicit, so the target may differ from the process
    running the pipeline (for example a free-threaded CPython 3.13 target
    while the pipeline runs on CPython 3.12).

    For a free-threaded target the version-specific ABI is the threaded ABI
    (e.g. ``cp313t``); per :func:`packaging.tags.cpython_tags` the interpreter
    component stays ``cp313`` and the stable ABI becomes ``abi3t``.

    :param python_version: Target Python version as a
        :class:`~packaging.version.Version`, a PEP 440 string (``"3.13"``)
        or a ``(major, minor)`` sequence.
    :param free_threaded: Whether the target is a free-threaded (PEP 703)
        CPython build.
    :param platforms: Ordered compatible platform tags (e.g.
        ``["manylinux_2_17_x86_64", "linux_x86_64"]``). Defaults to the
        running host's platforms via :func:`packaging.tags.platform_tags`.
    :returns: The deduplicated tags in best-match-first preference order.

    >>> order = cpython_mirror_tag_order((3, 13), platforms=["linux_x86_64"])
    >>> [str(tag) for tag in order[:2]]
    ['cp313-cp313-linux_x86_64', 'cp313-abi3-linux_x86_64']
    >>> threaded = cpython_mirror_tag_order(
    ...     (3, 13), free_threaded=True, platforms=["linux_x86_64"]
    ... )
    >>> str(threaded[0])
    'cp313-cp313t-linux_x86_64'
    """
    version = _coerce_version(python_version)
    version_tuple: tuple[int, ...] = (version.major, version.minor)
    interpreter = f"cp{version.major}{version.minor}"
    abi = f"{interpreter}{'t' if free_threaded else ''}"
    platform_list = list(platforms) if platforms is not None else None

    generated: list[Tag] = list(
        cpython_tags(version_tuple, abis=[abi], platforms=platform_list)
    )
    generated.extend(
        compatible_tags(
            version_tuple,
            interpreter=interpreter,
            platforms=platform_list,
        )
    )
    # The two generators can both yield the pure-Python tags; keep the first
    # (most preferred) occurrence of each Tag.
    return tuple(dict.fromkeys(generated))


@dataclass(frozen=True, slots=True)
class MirrorTarget:
    """
    A mirror image target: the interpreter version used for
    ``Requires-Python`` checks plus the worker node's ordered tag list.

    :param name: Stable human-readable target name, e.g.
        ``"cpython-3.13"`` or ``"cpython-3.13t-free-threaded"``.
    :param python_version: Target interpreter version evaluated against each
        artifact's ``Requires-Python``.
    :param tag_order: Ordered compatible tag strings supplied by the worker
        node, best match first. Compressed tag components (for example
        ``"cp313-cp313-manylinux_2_17_x86_64.manylinux2014_x86_64"``) are
        expanded when ranks are computed.
    :param free_threaded: Whether this is a free-threaded CPython target;
        informational, used by :meth:`for_cpython` when generating the order.
    """

    name: str
    python_version: Version
    tag_order: tuple[str, ...]
    free_threaded: bool = False

    def __post_init__(self) -> None:
        # Accept Tag entries as well as tag strings when constructing the
        # target directly; the rank map always works on serialized tag text.
        object.__setattr__(
            self, "tag_order", tuple(str(entry) for entry in self.tag_order)
        )

    @classmethod
    def for_cpython(
        cls,
        name: str,
        python_version: Version | str | Sequence[int],
        *,
        free_threaded: bool = False,
        platforms: Sequence[str] | None = None,
        tag_order: Sequence[str | Tag] | None = None,
    ) -> MirrorTarget:
        """
        Build a target, expanding the tag order with
        :func:`cpython_mirror_tag_order` unless the worker node already
        supplied its own ordered list via *tag_order*.
        """
        version = _coerce_version(python_version)
        if tag_order is None:
            ordered_tags = cpython_mirror_tag_order(
                version,
                free_threaded=free_threaded,
                platforms=platforms,
            )
            order = tuple(str(tag) for tag in ordered_tags)
        else:
            order = tuple(str(entry) for entry in tag_order)
        return cls(
            name=name,
            python_version=version,
            tag_order=order,
            free_threaded=free_threaded,
        )

    def tag_rank_map(self) -> dict[Tag, int]:
        """Map every expandable target tag to its best (smallest) order index."""
        ranks: dict[Tag, int] = {}
        for rank, entry in enumerate(self.tag_order):
            for tag in parse_tag(entry):
                ranks.setdefault(tag, rank)
        return ranks


@dataclass(frozen=True, slots=True)
class MirrorArtifact:
    """
    One wheel artifact entity as identified by the pipeline.

    The *artifact_id* is the caller's stable build identity; two records may
    carry the same *filename* (two different builds of the same wheel) but
    different identifiers and different *metadata*. Each record is judged
    independently against its own metadata.

    :param artifact_id: Caller-provided unique artifact/build identifier.
    :param filename: The wheel filename; its real tags are parsed from it.
    :param metadata: The artifact's own Core Metadata, or ``None`` when it
        has not been obtained yet. See :data:`MetadataInput` for accepted
        forms.
    """

    artifact_id: str
    filename: str
    metadata: MetadataInput = None


@dataclass(frozen=True, slots=True)
class MirrorCandidate:
    """
    The evaluation of one :class:`MirrorArtifact` against one
    :class:`MirrorTarget`.

    Eligible candidates (``eligible is True``) appear in
    :attr:`MirrorOrdering.ranked` ordered by :attr:`tag_rank` and carry their
    0-based :attr:`position` there. Non-eligible candidates appear in
    :attr:`MirrorOrdering.rejected` with one or more
    :attr:`RejectionReason` codes and a human-readable :attr:`detail`.
    """

    artifact_id: str
    filename: str
    name: str | None
    version: Version | None
    tags: frozenset[Tag]
    eligible: bool
    tag_rank: int | None
    matched_tag: Tag | None
    matched_tags: tuple[Tag, ...]
    metadata_state: MetadataState
    requires_python: SpecifierSet | None
    python_compatible: bool | None
    reasons: tuple[RejectionReason, ...]
    detail: str
    position: int | None = None


@dataclass(frozen=True, slots=True)
class MirrorOrdering:
    """
    The deterministic candidate order for one target.

    :attr:`ranked` contains exactly the eligible artifacts sorted by target
    tag preference (best filename-tag rank first, then filename and artifact
    id as deterministic tie-breaks). :attr:`rejected` contains every other
    artifact in a stable identity order.
    """

    target: MirrorTarget
    ranked: tuple[MirrorCandidate, ...]
    rejected: tuple[MirrorCandidate, ...]

    @property
    def first(self) -> MirrorCandidate | None:
        """The top-priority candidate, or ``None`` when nothing is eligible."""
        return self.ranked[0] if self.ranked else None

    def verdicts(self) -> tuple[MirrorCandidate, ...]:
        """All evaluated candidates: ranked first, then rejected."""
        return (*self.ranked, *self.rejected)

    def get(self, artifact_id: str) -> MirrorCandidate:
        """Return the verdict for *artifact_id* or raise ``KeyError``."""
        for candidate in self.verdicts():
            if candidate.artifact_id == artifact_id:
                return candidate
        raise KeyError(artifact_id)


def _format_metadata_error(exc: BaseException) -> str:
    """Flatten an :class:`~packaging.errors.ExceptionGroup` of metadata errors."""
    if isinstance(exc, ExceptionGroup):
        return "; ".join(_format_metadata_error(sub) for sub in exc.exceptions)
    return f"{type(exc).__name__}: {exc}"


def _evaluate_metadata(
    metadata: MetadataInput, target_version: Version
) -> tuple[
    MetadataState,
    SpecifierSet | None,
    bool | None,
    str,
    tuple[RejectionReason, ...],
]:
    """
    Evaluate an artifact's own metadata against the target version.

    Returns ``(state, requires_python, compatible, detail, reasons)`` where
    *compatible* is ``True``/``False`` for evaluable constraints and ``None``
    when the metadata is pending or invalid.
    """
    if metadata is None:
        return (
            MetadataState.PENDING,
            None,
            None,
            "Core Metadata has not been obtained yet",
            (RejectionReason.METADATA_PENDING,),
        )

    requires_python: SpecifierSet | None
    if isinstance(metadata, Metadata):
        try:
            requires_python = metadata.requires_python
        except InvalidMetadata as exc:
            return (
                MetadataState.INVALID,
                None,
                None,
                f"invalid Core Metadata: {exc}",
                (RejectionReason.METADATA_INVALID,),
            )
    elif isinstance(metadata, SpecifierSet):
        requires_python = metadata
    elif isinstance(metadata, bytes | str):
        try:
            parsed = Metadata.from_email(metadata)
        except (InvalidMetadata, ExceptionGroup) as exc:
            return (
                MetadataState.INVALID,
                None,
                None,
                f"cannot parse Core Metadata: {_format_metadata_error(exc)}",
                (RejectionReason.METADATA_INVALID,),
            )
        try:
            requires_python = parsed.requires_python
        except InvalidMetadata as exc:
            return (
                MetadataState.INVALID,
                None,
                None,
                f"invalid Core Metadata field: {exc}",
                (RejectionReason.METADATA_INVALID,),
            )
    else:  # pragma: no cover - guarded by the MetadataInput type and callers
        raise TypeError(
            "metadata must be None, a Metadata instance, raw Core Metadata "
            "bytes/str, or a SpecifierSet; got "
            f"{type(metadata).__name__}"
        )

    if requires_python is None:
        return (
            MetadataState.UNCONSTRAINED,
            None,
            True,
            "valid Core Metadata declares no Requires-Python constraint",
            (),
        )

    if requires_python.contains(target_version):
        return (
            MetadataState.CONSTRAINED,
            requires_python,
            True,
            f"Requires-Python {str(requires_python)!r} accepts target {target_version}",
            (),
        )

    return (
        MetadataState.CONSTRAINED,
        requires_python,
        False,
        f"Requires-Python {str(requires_python)!r} excludes target {target_version}",
        (RejectionReason.REQUIRES_PYTHON_INCOMPATIBLE,),
    )


def _evaluate_artifact(
    artifact: MirrorArtifact, target: MirrorTarget, rank_map: dict[Tag, int]
) -> MirrorCandidate:
    """Evaluate one artifact against one target (tag path + metadata path)."""
    reasons: list[RejectionReason] = []
    name: str | None = None
    version: Version | None = None
    tags: frozenset[Tag] = frozenset()
    tag_rank: int | None = None
    matched_tag: Tag | None = None
    matched_tags: tuple[Tag, ...] = ()
    filename_detail = ""

    try:
        name, version, _build, tags = parse_wheel_filename(artifact.filename)
    except InvalidWheelFilename as exc:
        reasons.append(RejectionReason.INVALID_WHEEL_FILENAME)
        filename_detail = f"invalid wheel filename: {exc}"

    if tags:
        hits = [(rank_map[tag], tag) for tag in tags if tag in rank_map]
        if hits:
            hits.sort(key=lambda hit: (hit[0], str(hit[1])))
            tag_rank = hits[0][0]
            matched_tag = hits[0][1]
            matched_tags = tuple(tag for _rank, tag in hits)
        else:
            reasons.append(RejectionReason.TAG_NOT_COMPATIBLE)

    (
        metadata_state,
        requires_python,
        python_compatible,
        metadata_detail,
        metadata_reasons,
    ) = _evaluate_metadata(artifact.metadata, target.python_version)
    reasons.extend(metadata_reasons)

    eligible = not reasons
    if filename_detail and metadata_detail:
        detail = f"{filename_detail}; {metadata_detail}"
    elif filename_detail:
        detail = filename_detail
    else:
        detail = metadata_detail

    return MirrorCandidate(
        artifact_id=artifact.artifact_id,
        filename=artifact.filename,
        name=name,
        version=version,
        tags=tags,
        eligible=eligible,
        tag_rank=tag_rank,
        matched_tag=matched_tag,
        matched_tags=matched_tags,
        metadata_state=metadata_state,
        requires_python=requires_python,
        python_compatible=python_compatible,
        reasons=tuple(reasons),
        detail=detail,
    )


def _eligible_sort_key(candidate: MirrorCandidate) -> tuple[int, str, str]:
    # Eligibility requires a tag match, so tag_rank is always set here.
    assert candidate.tag_rank is not None
    return candidate.tag_rank, candidate.filename, candidate.artifact_id


def rank_mirror_candidates(
    target: MirrorTarget,
    artifacts: Iterable[MirrorArtifact],
) -> MirrorOrdering:
    """
    Build the deterministic mirror candidate order for *target*.

    Every artifact is evaluated on its own real filename tags and its own
    Core Metadata ``Requires-Python`` against ``target.python_version``.
    Eligible artifacts are sorted by the position of their best matching
    filename tag in ``target.tag_order`` (the worker node's preference list);
    ties are broken by ``(filename, artifact_id)`` so the result never depends
    on the order in which artifacts were passed.

    :param target: The mirror target (version + ordered compatible tags).
    :param artifacts: The artifact entities to rank; the same filename may
        occur multiple times with different ``artifact_id``/metadata.
    :returns: A :class:`MirrorOrdering` with ``ranked`` candidates and
        ``rejected`` verdicts.

    >>> import packaging.mirror as mirror
    >>> target = mirror.MirrorTarget.for_cpython(
    ...     "cp313", "3.13", platforms=["linux_x86_64"]
    ... )
    >>> artifact = mirror.MirrorArtifact(
    ...     "build-1", "demo-1.0.0-py3-none-any.whl",
    ...     metadata="Metadata-Version: 2.4\\nName: demo\\nVersion: 1.0.0\\n",
    ... )
    >>> ordering = mirror.rank_mirror_candidates(target, [artifact])
    >>> ordering.first.artifact_id
    'build-1'
    >>> ordering.first.metadata_state.value
    'unconstrained'
    """
    rank_map = target.tag_rank_map()
    candidates = [
        _evaluate_artifact(artifact, target, rank_map) for artifact in artifacts
    ]

    ranked = sorted(
        (candidate for candidate in candidates if candidate.eligible),
        key=_eligible_sort_key,
    )
    ranked_with_position = tuple(
        replace(candidate, position=position)
        for position, candidate in enumerate(ranked)
    )

    rejected = tuple(
        sorted(
            (candidate for candidate in candidates if not candidate.eligible),
            key=lambda candidate: (candidate.artifact_id, candidate.filename),
        )
    )

    return MirrorOrdering(
        target=target,
        ranked=ranked_with_position,
        rejected=rejected,
    )
