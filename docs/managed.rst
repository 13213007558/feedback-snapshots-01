=============================
Managed local entry discovery
=============================

The default :func:`importlib_metadata.entry_points` and
:meth:`importlib_metadata.EntryPoint.load` APIs describe the interpreter's
ambient environment: distributions are discovered along ``sys.path`` through
every registered finder, and entry modules are imported by their dotted name
through the normal import machinery.  That model breaks down for a managed
plugin deployment where two directories ship the *same* distribution name and
the *same* entry module name:

* an internal service approves exactly one directory (the **managed root**);
* a development tool may already have imported the same-named module from the
  unapproved directory, so ``sys.modules`` is occupied;
* filtering metadata discovery to the approved directory selects the right
  distribution, but a plain ``EntryPoint.load()`` still resolves the module
  name against ``sys.modules``/``sys.path`` and can execute the other copy.

The ``importlib_metadata.managed`` convention adds path-local discovery and
distribution-bound loading so that the entry which actually executes comes
from the selected distribution, and so that an in-process collision is
reported to the caller as an explicit result instead of being silently
resolved to the pre-existing module.

Local discovery
---------------

:class:`~importlib_metadata.ManagedDiscovery` is constructed with the
operator-approved root directories.  Discovery scans only those roots for
``*.dist-info``/``*.egg-info`` metadata; ``sys.path`` and other meta-path
finders are never consulted::

    import importlib_metadata as im

    discovery = im.ManagedDiscovery("/srv/service/approved-plugins")
    dists = discovery.distributions()
    eps = discovery.entry_points(group="my.plugins", name="demo")

The functional helpers :func:`~importlib_metadata.managed_distributions`,
:func:`~importlib_metadata.managed_entry_points` and
:func:`~importlib_metadata.managed_entry` accept either one path or a
sequence of paths.  Every returned :class:`~importlib_metadata.EntryPoint`
is bound to the :class:`~importlib_metadata.Distribution` its metadata came
from (``entry_point.dist``).

Conflict-aware loading
----------------------

:meth:`~importlib_metadata.ManagedDiscovery.load` (or
:func:`~importlib_metadata.load_managed_entry`) resolves the entry module to
a file inside the selected distribution's own root and loads it by file
location.  The returned :class:`~importlib_metadata.ManagedLoadResult`
records the selected metadata, the module object that executed and its real
on-disk path, the resolution strategy, and a :class:`~importlib_metadata.ModuleConflict`
when the canonical module name was already occupied by a module from a
different location::

    result = discovery.load("demo", group="my.plugins")
    print(result.distribution.name, result.distribution.version)
    print(result.module_file)          # .../approved-plugins/demo_plugin.py
    print(result.conflict)             # ModuleConflict(existing_file=.../dev/demo_plugin.py, ...)
    label = result.value()            # the approved entry's callable result

Three conflict policies are available:

``"isolate"`` (default)
    The selected module is loaded under a private unique alias.  The
    conflicting canonical ``sys.modules`` entry -- the development tool's
    copy -- is left untouched and remains usable; both copies coexist and
    the result reports ``resolution="isolated"``.

``"raise"``
    A :class:`~importlib_metadata.ManagedConflictError` carrying the
    :class:`~importlib_metadata.ModuleConflict` is raised and nothing is
    loaded.  Use this when a collision must be a hard deployment error.

``"replace"``
    The selected file is loaded under the canonical module name, replacing
    the ``sys.modules`` entry.  Module objects already held by the development
    tool remain valid.

:func:`~importlib_metadata.inspect_entry_conflict` reports the collision
without loading anything, which is useful for diagnostics and pre-flight
checks.

No global state is changed by the default path: the convention never edits
``sys.path`` and never overwrites a conflicting canonical ``sys.modules``
entry.  After a managed call (and in a fresh interpreter after the process
exits), the stock ``entry_points()``/``EntryPoint.load()`` behavior is
unchanged and still resolves the ambient environment.

Reproducible acceptance scenario
--------------------------------

The repository ships a self-contained scenario that builds two temporary
packages returning different labels, loads the dev copy through the ordinary
entry path first, then discovers and calls the approved copy through the
managed convention.  It verifies the selected metadata, the module actually
loaded, the explicit conflict record, and the default behavior in a fresh
child interpreter::

    python acceptance_managed_entry.py

The same scenario is covered by ``tests/test_managed_entry.py`` (including
the end-to-end script run and the ``--default-only`` child mode).
