"""
cookiecutter.replay.

-------------------
"""

from __future__ import annotations

import json
import os
from collections import OrderedDict
from typing import TYPE_CHECKING, Any

from cookiecutter.utils import make_sure_path_exists

if TYPE_CHECKING:
    from collections.abc import Collection
    from pathlib import Path

# Bookkeeping added by Cookiecutter itself.  These values describe where a
# project came from rather than recording user input, so they are kept even
# when an allowlist is in use.
ALWAYS_KEEP = frozenset({'_template', '_output_dir', '_repo_dir', '_checkout'})


def get_file_name(replay_dir: Path | str, template_name: str) -> str:
    """Get the name of file."""
    suffix = '.json' if not template_name.endswith('.json') else ''
    file_name = f'{template_name}{suffix}'
    return os.path.join(replay_dir, file_name)


def is_retained(
    name: str,
    keep_fields: Collection[str] | None = None,
    exclude_fields: Collection[str] | None = None,
) -> bool:
    """Return whether a context entry may be saved to or reused from replay."""
    if exclude_fields and name in exclude_fields:
        return False
    if name in ALWAYS_KEEP or name.startswith('_'):
        # Underscore-prefixed entries configure the template (for example
        # ``_copy_without_render``) and are never prompted user input.
        return True
    if keep_fields is not None:
        return name in keep_fields
    return True


def filter_context(
    context: dict[str, Any],
    *,
    keep_fields: Collection[str] | None = None,
    exclude_fields: Collection[str] | None = None,
) -> dict[str, Any]:
    """Return a copy of *context* without fields the retention policy drops.

    ``keep_fields`` is an allowlist for user-supplied variables.  When it is
    ``None`` all variables are allowed.  ``exclude_fields`` is a denylist and
    takes precedence over the allowlist.  Cookiecutter's own bookkeeping
    entries are always kept.

    Both the ``cookiecutter`` mapping and the ``_cookiecutter`` copy of the
    original options are filtered.  That second copy matters for replay files
    written by older Cookiecutter versions: it contains user input too and
    must not become a side channel for filtered values.
    """
    if keep_fields is None and not exclude_fields:
        return context

    keep_set = None if keep_fields is None else frozenset(keep_fields)
    exclude_set = frozenset(exclude_fields or ())

    filtered: dict[str, Any] = OrderedDict(context)
    for section in ('cookiecutter', '_cookiecutter'):
        values = context.get(section)
        if isinstance(values, dict):
            filtered[section] = OrderedDict(
                (name, value)
                for name, value in values.items()
                if is_retained(name, keep_set, exclude_set)
            )
    return filtered


def dump(
    replay_dir: Path | str,
    template_name: str,
    context: dict[str, Any],
    *,
    keep_fields: Collection[str] | None = None,
    exclude_fields: Collection[str] | None = None,
) -> None:
    """Write json data to file, applying the replay retention policy."""
    make_sure_path_exists(replay_dir)

    if 'cookiecutter' not in context:
        msg = 'Context is required to contain a cookiecutter key'
        raise ValueError(msg)

    replay_file = get_file_name(replay_dir, template_name)
    retained_context = filter_context(
        context,
        keep_fields=keep_fields,
        exclude_fields=exclude_fields,
    )

    with open(replay_file, 'w', encoding="utf-8") as outfile:
        json.dump(retained_context, outfile, indent=2)


def load(
    replay_dir: Path | str,
    template_name: str,
    *,
    keep_fields: Collection[str] | None = None,
    exclude_fields: Collection[str] | None = None,
) -> dict[str, Any]:
    """Read json data from file, applying the replay retention policy."""
    replay_file = get_file_name(replay_dir, template_name)

    with open(replay_file, encoding="utf-8") as infile:
        context: dict[str, Any] = json.load(infile)

    if 'cookiecutter' not in context:
        msg = 'Context is required to contain a cookiecutter key'
        raise ValueError(msg)

    return filter_context(
        context,
        keep_fields=keep_fields,
        exclude_fields=exclude_fields,
    )
