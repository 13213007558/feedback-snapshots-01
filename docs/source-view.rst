.. _source-view:

====================
 Package source view
====================

:func:`packages_distributions` answers the inventory question "which
distribution packages provide each top-level import name?" by combining
two pieces of metadata per distribution:

* the explicit ``top_level.txt`` registration, when present;
* otherwise the top-level names inferred from the distribution's file
  listing (``RECORD``, ``installed-files.txt`` or ``SOURCES.txt``).

That mapping deliberately keeps every contributor of a shared namespace
and never deduplicates distributions whose names normalize to the same
value.  It does not, however, record *how* each name was established, and
some installations -- notably editable installs without a file manifest --
carry metadata that cannot prove which modules they provide.

The optional source view adds that provenance without changing the mapping
that existing consumers rely on.

Using the view
==============

Pass ``sources=True`` to :func:`packages_distributions` to receive a
:class:`PackageSourceReport` instead of a plain mapping:

.. code-block:: python

    import importlib_metadata as im

    report = im.packages_distributions(sources=True)

    # The report is itself a package -> [distribution, ...] mapping,
    # so existing consumers keep working unchanged.
    report["my_namespace"]

    for candidate in report.candidates:
        print(candidate.distribution, candidate.evidence, candidate.origin)

For a scoped, reproducible inventory of explicit search locations (two
local directories and/or zip/egg/wheel archives), call
:func:`packages_distributions_sources` with an ordered ``paths`` list.  The
order is discovery order: swapping two directories swaps the order of
their contributors in the mapping lists, while the evidence attached to
each candidate stays the same.

.. code-block:: python

    report = im.packages_distributions_sources(
        ["/srv/inventory/search_a", "/srv/inventory/search_b",
         "/srv/inventory/search_b/pkg-2.0-py3-none-any.whl"]
    )
    print(report.format())          # human-readable forensic report
    print(report.to_json(indent=2))  # JSON-serializable full record

Evidence kinds
==============

Each :class:`PackageSource` association carries one of three evidence
states, also recorded per :class:`DistributionSource` candidate:

``declared``
    The top-level name is listed in the distribution's ``top_level.txt``
    (explicit registration).  ``PackageSource.files`` points at the
    ``top_level.txt`` member that was read.

``inferred``
    The name is derived from manifest files that actually resolve on disk
    or inside an archive.  ``PackageSource.files`` lists the concrete
    files (for example ``.../search_b/shared_ns/beta.py`` or
    ``.../pkg.whl/pkg/__init__.py``) behind the inference.

``missing``
    The distribution has neither a non-empty ``top_level.txt`` nor a
    usable file listing.  Such a candidate appears in
    :attr:`PackageSourceReport.missing` with an empty ``packages`` tuple:
    no module names are attributed to it.  In particular, the view never
    guesses modules from a sibling directory name or from the
    ``.dist-info`` stem.

Every discovered candidate is retained independently.  Two distributions
whose names normalize identically (for example ``Sv_Dup_Pkg`` in a
directory and ``sv-dup-pkg`` in a wheel) appear as two candidates with
different ``origin_kind`` (``directory`` vs ``archive``); the mapping
contains both distribution names.

The inventory only reads metadata and manifest files.  It never imports
the packages it lists.

Command line
============

The diagnostic module can print the same report:

.. code-block:: console

    python -m importlib_metadata.diagnose --sources \
        /path/to/search_a /path/to/search_b /path/to/pkg.whl

Without ``--sources`` the command keeps its original plain per-path
listing.

Acceptance scenario
===================

The repository ships a ready-made scenario that exercises the whole
contract.  A builder creates two local search directories plus a zip
wheel under a temporary root (and a materialized copy lives under
``tests/data/source_view/``):

* ``search_a`` holds a shared-namespace fragment declared by
  ``sv-ns-alpha`` via ``top_level.txt``, a directory-backed
  ``Sv_Dup_Pkg`` inferred from ``RECORD``, and a manifest-less editable
  ``sv-editable-one`` next to a deliberately matching decoy directory
  ``sv_editable_one/``;
* ``search_b`` holds the second shared-namespace fragment inferred for
  ``sv-ns-beta`` from ``RECORD`` and the zip wheel
  ``sv_dup_pkg-2.0-py3-none-any.whl`` whose name normalizes to the same
  ``sv_dup_pkg`` as the directory copy and which declares its package via
  an in-archive ``top_level.txt``.

Run the order-swap verification:

.. code-block:: console

    .venv/bin/python verify_source_view.py
    .venv/bin/python verify_source_view.py --root /tmp/source-view-demo --json-out report.json
    .venv/bin/pytest tests/test_source_view.py

The verifier runs both directory orders, compares the found files and
evidence fingerprints, asserts the flipped shared-namespace mapping
order, confirms both normalized-equal sources are retained, confirms the
missing-evidence distribution claims no modules and that the decoy
directory is never mapped, exercises the legacy
:func:`packages_distributions` path through ``sys.path``, and checks that
no business package is imported.
