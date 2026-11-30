Release Gating
==============

.. currentmodule:: packaging.release

Release teams maintain *maintenance lines* that each admit candidates only
above a patch *baseline*. A :class:`ReleasePolicy` expresses that baseline as a
:class:`~packaging.specifiers.SpecifierSet`, reusing the existing :pep:`440`
machinery. The same policy can be shared by several lines; per-line
:class:`TemporaryApproval` and :class:`EmergencyRevocation` objects carry the
line-scoped state.

Candidates keep their :pep:`440` identity. :func:`classify` distinguishes
prereleases (including development releases), plain public releases, and public
releases carrying a local ``+suffix``. Approvals only relax the baseline bound
inside an explicit version range and time window; they never replace the
candidate-kind filtering. An emergency revocation takes effect immediately for
every later evaluation.

:class:`ReleaseRecord` freezes the exact inputs of a decision so an auditor can
replay it later, even after the live policy has changed.

Usage
-----

.. doctest::

    >>> from datetime import datetime, timezone
    >>> from packaging.release import (
    ...     EmergencyRevocation,
    ...     ReleaseCandidate,
    ...     ReleasePolicy,
    ...     TemporaryApproval,
    ... )
    >>> from packaging.specifiers import SpecifierSet
    >>> from packaging.version import Version

    >>> policy = ReleasePolicy(
    ...     SpecifierSet(">=1.5.0"),
    ...     allow_prereleases=True,
    ...     approvals=[
    ...         TemporaryApproval(
    ...             line="1.x",
    ...             versions=SpecifierSet(">=1.4.0,<1.5.0"),
    ...             valid_from=datetime(2026, 1, 1, tzinfo=timezone.utc),
    ...             valid_until=datetime(2026, 4, 1, tzinfo=timezone.utc),
    ...         )
    ...     ],
    ... )

    >>> now = datetime(2026, 2, 1, tzinfo=timezone.utc)
    >>> policy.evaluate(ReleaseCandidate(Version("1.6.0"), "1.x"), now).accepted
    True
    >>> policy.evaluate(ReleaseCandidate(Version("1.4.2"), "1.x"), now).accepted
    True
    >>> policy.evaluate(ReleaseCandidate(Version("1.4.2"), "2.x"), now).accepted
    False

Reference
---------

.. autoclass:: CandidateKind
    :members:

.. autofunction:: classify

.. autoclass:: ReleaseCandidate
    :members:
    :exclude-members: __init__, __new__

.. autoclass:: TemporaryApproval
    :members:
    :exclude-members: __init__, __new__

.. autoclass:: EmergencyRevocation
    :members:
    :exclude-members: __init__, __new__

.. autoclass:: ReleaseDecision
    :members:
    :exclude-members: __init__, __new__

.. autoclass:: ReleaseRecord
    :members:
    :exclude-members: __init__, __new__

.. autoclass:: ReleasePolicy
    :members:
    :exclude-members: __init__
