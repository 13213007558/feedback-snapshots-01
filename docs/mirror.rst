Wheel mirror candidate ordering
================================

.. currentmodule:: packaging.mirror

The release pipeline for an offline wheel mirror maintains ordered
compatibility-tag lists for each target interpreter (for example a regular
CPython and a free-threaded CPython) from worker nodes. A tag match only
proves that a wheel's ABI and platform are compatible; it does not account
for the version constraint declared in the artifact's own Core Metadata
(``Requires-Python``).

This module joins the two pieces of evidence on one caller-supplied artifact
entity:

* the real tags parsed from the wheel filename with
  :func:`packaging.utils.parse_wheel_filename`;
* the artifact's own Core Metadata ``Requires-Python``, evaluated with
  :class:`packaging.specifiers.SpecifierSet` against the target interpreter
  version;
* the target's ordered tag preference list (expanded with
  :mod:`packaging.tags` or supplied by the worker node).

:func:`rank_mirror_candidates` returns a :class:`MirrorOrdering` with the
eligible candidates sorted by tag preference and every rejected artifact
carrying a machine-readable :class:`RejectionReason`. The ordering is
deterministic and independent of the order in which artifacts were passed,
so two builds sharing one filename are judged separately through their
caller-provided :class:`MirrorArtifact` identifiers and metadata.

.. versionadded:: 26.4

Usage
-----

.. doctest::

    >>> from packaging.mirror import MirrorArtifact, MirrorTarget, rank_mirror_candidates
    >>> regular = MirrorTarget.for_cpython(
    ...     "cpython-3.13", "3.13", platforms=["manylinux_2_17_x86_64"]
    ... )
    >>> free_threaded = MirrorTarget.for_cpython(
    ...     "cpython-3.13t", "3.13", free_threaded=True,
    ...     platforms=["manylinux_2_17_x86_64"],
    ... )
    >>> top_wheel = "demo-2.0.0-cp313-cp313-manylinux_2_17_x86_64.whl"
    >>> artifacts = [
    ...     MirrorArtifact(
    ...         "build-narrow", top_wheel,
    ...         metadata="Metadata-Version: 2.4\nName: demo\nVersion: 2.0.0\n"
    ...                  "Requires-Python: ==3.12.*\n",
    ...     ),
    ...     MirrorArtifact(
    ...         "build-fixed", top_wheel,
    ...         metadata="Metadata-Version: 2.4\nName: demo\nVersion: 2.0.0\n"
    ...                  "Requires-Python: >=3.13\n",
    ...     ),
    ...     MirrorArtifact(
    ...         "build-pure", "demo-1.9.0-py3-none-any.whl",
    ...         metadata="Metadata-Version: 2.4\nName: demo\nVersion: 1.9.0\n",
    ...     ),
    ...     MirrorArtifact("build-pending", "demo-1.7.0-cp313-abi3-manylinux_2_17_x86_64.whl"),
    ... ]
    >>> ordering = rank_mirror_candidates(regular, artifacts)
    >>> [candidate.artifact_id for candidate in ordering.ranked]
    ['build-fixed', 'build-pure']
    >>> ordering.get("build-narrow").reasons
    (<RejectionReason.REQUIRES_PYTHON_INCOMPATIBLE: 'requires_python_incompatible'>,)
    >>> threaded_ordering = rank_mirror_candidates(free_threaded, artifacts)
    >>> threaded_ordering.first.artifact_id
    'build-pure'

The three metadata outcomes are directly observable: valid metadata without
``Requires-Python`` is :attr:`MetadataState.UNCONSTRAINED` and stays eligible;
``metadata=None`` is :attr:`MetadataState.PENDING` with
:attr:`RejectionReason.METADATA_PENDING`; a constraint that excludes the
target version is :attr:`MetadataState.CONSTRAINED` with
:attr:`RejectionReason.REQUIRES_PYTHON_INCOMPATIBLE`. Unparseable metadata is
reported as :attr:`MetadataState.INVALID` /
:attr:`RejectionReason.METADATA_INVALID` instead of raising.

A runnable local drill with regular and free-threaded targets (including an
order-swap replay) lives in ``tasks/mirror_drill.py`` in the source
distribution checkout.

Reference
---------

.. automodule:: packaging.mirror
   :members:
