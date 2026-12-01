.. change::
    :tags: bug, usecase

    Error diagnostics produced through :class:`.RichTraceback` (and the
    built-in text/HTML error templates) now attribute each stack frame to
    the exact template version that was compiled into the executing module.
    :class:`.ModuleInfo` pins the compiled template and generated module
    source snapshots (with a ``sha256`` version digest), and generated
    modules carry a private reference back to their own ``ModuleInfo`` so
    frame resolution no longer depends on the path/name-keyed registry
    entries that a later recompilation of a same-named template may
    overwrite.  A long-lived preview process that keeps rendering a warmed
    precompiled result after the template file was replaced therefore
    reports the old version's template identifier and line number, never
    lines from the replaced file.  The original exception object and chain
    are left intact.  New structured API: :class:`.TemplateLocation`,
    :attr:`.RichTraceback.locations`,
    :attr:`.RichTraceback.reverse_locations`,
    :attr:`.RichTraceback.primary_location`,
    :attr:`.RichTraceback.template_id` and
    :attr:`.RichTraceback.template_filename`; compile exceptions now carry
    the stable template URI in ``uri``.  A runnable three-template drill
    with a registered custom error page was added under
    ``examples/source_location/`` and regression tests under
    ``test/test_source_location.py``.
