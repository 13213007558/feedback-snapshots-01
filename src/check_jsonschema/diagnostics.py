"""
Shared-diagnostics support.

When shared diagnostics are enabled, output is reduced to information which is
safe to publish in shared CI logs:

- files are identified by relative, location-independent identifiers, never by
  absolute paths or other machine-local filesystem details
- rule failures are described by their public JSON path and error category
  only, never by their message (which can quote instance data)
- parse failures are described by their error category only, never by parser
  details such as line and column information

The detailed, local diagnostics remain available with shared diagnostics
disabled (the default).
"""

from __future__ import annotations

import os
import pathlib
import typing as t

import jsonschema


def relative_file_identifier(path: pathlib.Path | str) -> str:
    """
    Reduce a filesystem path to a relative identifier safe for shared logs.

    Paths inside the current working directory are rendered relative to it.
    Other paths fall back to their basename, so that directory layout and
    machine-local prefixes are never disclosed.
    """
    path_str = os.fspath(path)
    if path_str == "<stdin>":
        return path_str
    try:
        relative = pathlib.PurePath(path_str).relative_to(pathlib.Path.cwd())
    except ValueError:
        return pathlib.PurePath(path_str).name
    return relative.as_posix()


def parse_error_category(err: BaseException) -> str:
    """
    Return the public category for a parse failure.

    The category is the exception type name of the underlying parser error
    when one is available, and that of the wrapper otherwise. It never
    includes the error message or position information.
    """
    cause = err.__cause__
    if cause is not None:
        return type(cause).__name__
    return type(err).__name__


def validation_error_category(err: jsonschema.ValidationError) -> str:
    """
    Return the public category for a schema validation failure.

    The category is the failing JSON Schema keyword (e.g. ``"type"`` or
    ``"minimum"``), or ``"schema"`` when no keyword is associated with the
    failure.
    """
    if err.validator is None:
        return "schema"
    return str(err.validator)
