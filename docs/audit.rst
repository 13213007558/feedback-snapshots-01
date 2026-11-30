Batch dependency auditing
=========================

.. currentmodule:: packaging.audit

An auditing workflow has to answer a question that a single
:meth:`~packaging.markers.Marker.evaluate` call cannot: given a dependency
manifest, the interpreter/platform data a publishing platform collected for
several target environments, and the extras and dependency groups a business
side selected, *which requirements would be installed on each target, and
why*?

:func:`audit_batch` evaluates every selected requirement's marker against
every target and returns an :class:`AuditReport`. Unlike
:meth:`~packaging.markers.Marker.evaluate`, an audit never reads the auditing
machine: a target only "knows" the keys its mapping supplies, so a marker
referencing an unsupplied key is reported as
:data:`AuditDecision.INCONCLUSIVE` instead of being silently filled in from
:func:`~packaging.markers.default_environment`. The single-requirement
:meth:`~packaging.markers.Marker.evaluate` behavior is unchanged.

.. versionadded:: 26.4

Inputs and snapshots
--------------------

The platform side passes target environments; the business side passes the
selected extras, dependency groups, and the group contents (the
``[dependency-groups]`` table). All inputs are copied into an immutable
:class:`AuditSnapshot` before evaluation, so later mutation of the caller's
mappings and sets cannot affect the stored report.

.. doctest::

    >>> from packaging.audit import AuditDecision, AuditReport, audit_batch
    >>> targets = {
    ...     "linux": {
    ...         "python_version": "3.12",
    ...         "sys_platform": "linux",
    ...         "os_name": "posix",
    ...     },
    ...     "partial": {"python_version": "3.11"},
    ... }
    >>> groups = {
    ...     "dev": ['pytest; python_version < "3.13" and os_name == "posix"'],
    ... }
    >>> report = audit_batch(
    ...     targets,
    ...     extras={"cov"},
    ...     dependency_groups=["dev"],
    ...     group_sources=groups,
    ... )
    >>> report.snapshot.extras
    frozenset({'cov'})
    >>> report.snapshot.targets["partial"]
    mappingproxy({'python_version': '3.11'})

Three distinguishable decisions
-------------------------------

Each :class:`AuditEntry` carries an :class:`AuditDecision`, a human-readable
reason, and a :class:`MarkerTrace` with one :class:`GroupTrace` per ``or``
group and one :class:`TraceAtom` per comparison. Skipped comparisons (short
circuit) are recorded with ``evaluated=False``.

.. doctest::

    >>> for entry in report.entries:
    ...     print(entry.target, entry.decision.value, "-", entry.reason)
    linux included - marker evaluated to true
    partial inconclusive - missing environment information for key(s): os_name

A marker whose conditions are all available but false is
:data:`AuditDecision.EXCLUDED`; when several ``or`` groups exist and one
matches, the reason names the matching group.

Reports are plain data and round-trip through JSON, so a second reviewer can
reload a stored report without access to the original mappings:

.. doctest::

    >>> restored = AuditReport.from_json(report.to_json())
    >>> restored.entries[0].decision is AuditDecision.INCLUDED
    True

Reference
---------

.. automodule:: packaging.audit
    :members:
    :exclude-members: __init__
