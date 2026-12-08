"""Compatibility loader for the APSW package.

The APSW implementation is the compiled extension
``__init__<EXTENSION_SUFFIX>`` (for example
``__init__.cpython-312-darwin.so``).  Normal imports resolve that extension
directly.  Some editable-install import finders only look for an
``__init__.py`` file, so this thin loader locates the compiled extension next
to this file, loads it as the ``apsw`` package and exposes its namespace.
The compiled extension remains the real APSW module; this file adds no
behaviour of its own.
"""

import importlib.machinery as _machinery
import importlib.util as _util
import os as _os
import sys as _sys

_here = _os.path.dirname(_os.path.abspath(__file__))
_loaded = False
for _suffix in _machinery.EXTENSION_SUFFIXES:
    _extension_path = _os.path.join(_here, "__init__" + _suffix)
    if _os.path.isfile(_extension_path):
        _spec = _util.spec_from_file_location(__name__, _extension_path)
        _extension_module = _util.module_from_spec(_spec)
        _extension_module.__path__ = [_here]
        _sys.modules[__name__] = _extension_module
        assert _spec.loader is not None
        _spec.loader.exec_module(_extension_module)
        _loaded = True
        break

if not _loaded:
    raise ImportError(
        "APSW compiled extension (__init__*.so / __init__*.pyd) was not found "
        f"next to {__file__}; rebuild APSW with the session extension enabled "
        "(see setup.apsw)."
    )
