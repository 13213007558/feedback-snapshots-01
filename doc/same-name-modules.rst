Investigating same-named modules
================================

``script/investigate_same_name_modules.py`` builds two temporary source
trees. Each tree contains ``sharedpkg`` with a different
``constants.VALUE``. The script warms tree A through a package-relative
import, swaps ``sys.path`` to tree B, and asks the same manager for the
consumer in three ways:

* by module name with ``ast_from_module_name()``;
* by file with ``ast_from_file()``;
* by module name with ``context_file`` pointing at tree B.

For each call the report shows the module's file, its own ``LOCAL``
constant, the imported ``VALUE`` and the file where that value was
defined. It also records every ``file_from_module_name()`` call and whether
it was served from the manager cache.

Run it from the repository root::

   python -m script.investigate_same_name_modules
   python -m script.investigate_same_name_modules --json
   python -m script.investigate_same_name_modules --json --check
   python -m script.investigate_same_name_modules --keep

``--check`` asserts the behavior of the current checkout and is suitable as
a regression check; it exits non-zero on a mismatch. ``--json`` emits a
single JSON document containing the probes, direct resolution results,
cache snapshots and the check result. The temporary trees are removed at
exit unless ``--keep`` is passed; each report states the retained path.

Reading the result
~~~~~~~~~~~~~~~~~~

* ``provenance = current tree``: the inferred value was defined under the
  tree that is at the front of ``sys.path``.
* ``provenance = previously cached tree``: the tree was built earlier and is
  reused even though another tree is now first on ``sys.path``.
* ``provenance = no source file``: the module has no source location; its
  values come from the runtime-built representation of a builtin or
  extension module.
* ``file_from_module_name`` log lines show ``cache_hit=True`` when the
  manager's ``_mod_file_cache`` entry was reused and ``cache_hit=False``
  when it resolved again (possibly still returning the old tree because of
  the lower-level spec LRUs).

Measured behavior on this checkout
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

After warming tree A:

* the module-name entry returns the cached tree A object without calling
  ``file_from_module_name()``;
* ``ast_from_file()`` on tree B builds tree B's ``consumer`` (its
  ``LOCAL`` is ``B-local``), but the relative ``from .constants import
  VALUE`` still reuses cached tree A's ``sharedpkg.constants`` and infers
  ``A``;
* the explicit ``context_file`` entry still returns the cached tree A
  module because the module-name cache is consulted first;
* direct ``file_from_module_name()`` keeps returning tree A until
  ``_mod_file_cache``, each finder's ``find_module`` LRU and
  ``astroid.interpreter._import.spec._find_spec`` are all cleared;
* a fresh manager with a cleared cache and only tree B on ``sys.path``
  infers ``B``.

Practical advice
~~~~~~~~~~~~~~~~

* Do not treat a module-name lookup as project-scoped. ``AstroidManager``
  is a Borg: all instances share ``astroid_cache`` and ``_mod_file_cache``.
* Call ``clear_cache()`` when switching to another checkout, virtualenv or
  source tree, or create a separate process per project. Clearing only
  ``astroid_cache`` or only ``_mod_file_cache`` is not enough because the
  imported-spec LRUs survive.
* Prefer the file entry when the caller already knows the file, but verify
  the definition file of each inferred value: a freshly built module can
  still import a same-named constant from an older cached module.
* Use ``module.file`` to check where the tree came from, and
  ``inferred.root().file`` to check where an inferred value was defined.
  ``module.pure_python is False`` and ``module.file is None`` identify
  builtins or extension modules with no source to locate.
