"""Inspecting module"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from contextlib import suppress
from functools import partial
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version
from pathlib import PosixPath
from typing import Any
from typing import Literal
from typing import Protocol
from typing import TextIO
from typing import TYPE_CHECKING
from typing import Union

from dynaconf.base import _is_key_internal
from dynaconf.loaders.base import SourceMetadata
from dynaconf.nodes import DataDict
from dynaconf.nodes import DataList
from dynaconf.utils.functional import empty
from dynaconf.utils.parse_conf import Lazy
from dynaconf.vendor.ruamel.yaml import YAML

if TYPE_CHECKING:  # pragma: no cover
    from dynaconf.base import LazySettings
    from dynaconf.base import Settings


# Dumpers config

json_pretty = partial(json.dump, indent=2, default=str)
json_compact = partial(json.dump, default=str)


def yaml_dumper_with_defaults(data: dict, text_stream: TextIO) -> None:
    """Easier way to get YAML dumper to handle unseralizable types"""
    yaml = YAML()
    # let JSON handle unserializable types and then load it back
    data = json.loads(json.dumps(data, default=str))
    yaml.default_flow_style = False
    yaml.dump(data, text_stream)


builtin_dumpers = {
    "yaml": yaml_dumper_with_defaults,
    "json": json_pretty,
    "json-compact": json_compact,
}

DumperPreset = Union[Literal["yaml"], Literal["json"], Literal["json-compact"]]


class DumperType(Protocol):
    def __call__(
        self, data: dict, text_stream: TextIO
    ) -> None:  # pragma: no cover
        ...


class ReportBuilderType(Protocol):
    def __call__(
        self,
        *,
        key: str | None,
        env: str | None,
        new_first: bool | None,
        include_internal: bool | None,
        history_limit: int | None,
        current: Any,
        history: list[dict] | None,
    ) -> dict:  # pragma: no cover
        ...


class KeyNotFoundError(Exception):
    pass


class EnvNotFoundError(Exception):
    pass


class OutputFormatError(Exception):
    pass


# Value reported in place of restricted (non-public) field values
REDACTED_VALUE = "***redacted***"


def _normalize_key(key: str) -> str:
    """Canonicalize a key path: upper-case with ``.`` as the separator.

    ``DB__PASSWORD``, ``db.password`` and ``db_password`` all become
    ``DB.PASSWORD``, while distinct paths such as ``DB.PASSWORD`` and
    ``DB.PASSWORDLESS`` stay distinct.
    """
    return key.replace("__", ".").replace("_", ".").upper()


def _is_restricted(
    dotted_key: str, restricted_keys: str | list[str] | tuple[str, ...]
) -> bool:
    """True when a dotted key path matches any of the restricted key names.

    Matching is case-insensitive and ignores the nested separator, so a
    restricted ``db.password`` matches ``DB__PASSWORD`` / ``DB.PASSWORD``.
    """
    if isinstance(restricted_keys, str):
        restricted_keys = [restricted_keys]
    normalized = _normalize_key(dotted_key)
    return any(
        normalized == _normalize_key(candidate)
        or normalized.startswith(_normalize_key(candidate) + ".")
        for candidate in restricted_keys
    )


def _flatten_data(data: Any, prefix: str = "") -> dict[str, Any]:
    """Flatten a nested dict into ``{"DOTTED.KEY": leaf_value}`` pairs.

    Lists and scalar values are treated as leaf values; only nested dicts are
    traversed.
    """
    flat: dict[str, Any] = {}
    if isinstance(data, (DataDict, dict)):
        for key, value in data.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, (DataDict, dict)):
                flat.update(_flatten_data(value, path))
            else:
                flat[path] = value
    else:
        flat[prefix] = data
    return flat


def build_change_events(
    settings: Settings | LazySettings,
    *,
    restricted_keys: str | list[str] | tuple[str, ...] | None = None,
    env: str | None = None,
    include_internal: bool = False,
) -> list[dict]:
    """Walk the loading history and emit one event per value assignment.

    The returned list is in chronological (oldest-first) order so support
    personnel can see the exact sequence of configuration changes. Public
    fields carry their actual value; restricted fields only record that a
    change happened, never the value itself.
    """
    restricted_keys = restricted_keys or []
    env_filter = None  # type: ignore
    if env:
        target = settings.from_env(env)
        registered_envs = {
            src_meta.env for src_meta in target.loaded_by_loaders.keys()
        }
        if env.lower() not in registered_envs:
            raise EnvNotFoundError(f"The requested env is not valid: {env!r}")

        def env_filter(src: SourceMetadata) -> bool:  # noqa: F811
            return src.env.lower() == env.lower()

    internal_identifiers = ["default_settings", "_root_path"]
    events: list[dict] = []
    sequence = 0
    for source_metadata, source_data in settings.loaded_by_loaders.items():
        if env_filter is not None and not env_filter(source_metadata):
            continue
        if (
            not include_internal
            and source_metadata.identifier in internal_identifiers
        ):
            continue

        for dotted_key, raw_value in _flatten_data(source_data).items():
            if not include_internal and _is_key_internal(dotted_key.split(".")[0]):
                continue
            restricted = _is_restricted(dotted_key, restricted_keys)
            value = (
                REDACTED_VALUE
                if restricted
                else _ensure_serializable(raw_value)
            )
            events.append(
                {
                    "sequence": sequence,
                    "key": dotted_key,
                    "value": value,
                    "restricted": restricted,
                    "loader": source_metadata.loader,
                    "identifier": source_metadata.identifier,
                    "env": source_metadata.env,
                    "merged": source_metadata.merged,
                }
            )
            sequence += 1
    return events


def inspect_settings(
    settings: Settings | LazySettings,
    key: str | None = None,
    env: str | None = None,
    *,
    new_first: bool = True,
    history_limit: int | None = None,
    include_internal: bool = False,
    to_file: str | PosixPath | None = None,
    print_report: bool = False,
    dumper: DumperPreset | DumperType | None = None,
    report_builder: ReportBuilderType | None = None,
):
    """
    Print and return the loading history of a settings object.

    Optional arguments must be provided as kwargs.

    :param settings: A Dynaconf instance
    :param key: String dotted path. E.g "path.to.key"
    :param env: Filter by this env

    :param new_first: If True, uses newest to oldest loading order
    :param history_limit: Limits how many entries are shown
    :param include_internal: If True, include internal loaders (e.g. defaults).
        This has effect only if key is not provided.
    :param to_file: If specified, write to this filename
    :param print_report: If true, prints the dumped report to stdout
    :param dumper: Accepts preset strings (e.g. "yaml", "json") or custom
        dumper callable ``(dict, TextIO) -> None``. Defaults to "yaml"
    :param report_builder: if provided, it is used to generate the report

    :return: Dict with a dict containing report data
    :rtype: dict
    """
    # choose dumper and report builder
    if dumper is None:
        _dumper = builtin_dumpers["yaml"]
    elif isinstance(dumper, str):
        _dumper = builtin_dumpers.get(dumper)
        if _dumper is None:
            raise OutputFormatError(
                f"The desired format is not available: {dumper!r}"
            )
    else:
        _dumper = dumper

    _report_builder = report_builder or _default_report_builder

    # get history and apply optional arguments
    original_settings = settings

    env_filter = None  # type: ignore
    if env:
        settings = settings.from_env(env)
        registered_envs = {
            src_meta.env for src_meta in settings.loaded_by_loaders.keys()
        }
        if env.lower() not in registered_envs:
            raise EnvNotFoundError(f"The requested env is not valid: {env!r}")

        def env_filter(src: SourceMetadata) -> bool:  # noqa: F811
            return src.env.lower() == env.lower()

    history = get_history(
        original_settings,
        key=key,
        filter_callable=env_filter,
        include_internal=include_internal,
    )

    if new_first:
        history.reverse()

    if history_limit:
        history = history[:history_limit]

    if key:
        current_value = settings.get(key)
    else:
        current_value = settings.as_dict()

    # format output
    dict_report = _report_builder(
        history=history,
        current=current_value,
        key=key,
        env=env,
        new_first=new_first,
        history_limit=history_limit,
        include_internal=include_internal,
    )

    dict_report["current"] = _ensure_serializable(dict_report["current"])

    # write to stdout AND/OR to file AND return
    if to_file is not None:
        _encoding = settings.get("ENCODER_FOR_DYNACONF")
        with open(to_file, "w", encoding=_encoding) as file:
            _dumper(dict_report, file)

    if print_report is True:
        _dumper(dict_report, sys.stdout)

    return dict_report


def diagnose_settings(
    settings: Settings | LazySettings,
    key: str | None = None,
    env: str | None = None,
    *,
    restricted_keys: str | list[str] | tuple[str, ...] | None = None,
    new_first: bool = False,
    include_internal: bool = False,
    to_file: str | PosixPath | None = None,
    print_report: bool = False,
    dumper: DumperPreset | DumperType | None = None,
):
    """
    Build a support-oriented diagnostic report of the loading history.

    Unlike :func:`inspect_settings`, this view is meant to be shared with
    support personnel. It exposes:

    - the ordered sequence of every value assignment (the change order);
    - the final value of public (non-restricted) fields;
    - for restricted fields, only the fact that a change happened
      (``value`` is redacted, both in the history and in ``current``).

    The library entry and the ``dynaconf diagnose`` CLI command share this
    same function, so their content scope is identical.

    Optional arguments must be provided as kwargs.

    :param settings: A Dynaconf instance
    :param key: Dotted path. E.g ``"path.to.key"``; filters the report
    :param env: Filter by this env
    :param restricted_keys: One or more key names whose values must never be
        exposed. Matching is case-insensitive and separator-agnostic.
    :param new_first: If True, lists changes newest-first instead of the
        chronological oldest-first default.
    :param include_internal: If True, include internal loaders (e.g defaults).
    :param to_file: If specified, write to this filename
    :param print_report: If true, prints the dumped report to stdout
    :param dumper: Preset string (e.g ``"yaml"``, ``"json"``) or custom
        dumper callable ``(dict, TextIO) -> None``. Defaults to ``"yaml"``.

    :return: Dict containing the diagnostic report
    :rtype: dict
    """
    if dumper is None:
        _dumper = builtin_dumpers["yaml"]
    elif isinstance(dumper, str):
        _dumper = builtin_dumpers.get(dumper)
        if _dumper is None:
            raise OutputFormatError(
                f"The desired format is not available: {dumper!r}"
            )
    else:
        _dumper = dumper

    events = build_change_events(
        settings,
        restricted_keys=restricted_keys,
        env=env,
        include_internal=include_internal,
    )

    if key:
        target = _normalize_key(key)
        events = [
            event
            for event in events
            if _normalize_key(event["key"]) == target
        ]
        if not events:
            raise KeyNotFoundError(f"The requested key was not found: {key!r}")

    # Compute the final values from the chronological order first.
    current = _diagnostic_current(events)

    # Chronological change order by default; invert on demand.
    if new_first:
        events.reverse()

    report = {
        "header": {
            "view": "diagnostic",
            "env_filter": str(env),
            "key_filter": str(key),
            "new_first": str(new_first),
            "include_internal": str(include_internal),
            "restricted_keys": list(restricted_keys or []),
        },
        "current": current,
        "changes": events,
    }

    if to_file is not None:
        _encoding = settings.get("ENCODER_FOR_DYNACONF")
        with open(to_file, "w", encoding=_encoding) as file:
            _dumper(report, file)

    if print_report is True:
        _dumper(report, sys.stdout)

    return report


def _diagnostic_current(events: list[dict]) -> dict:
    """Collapse change events into the final value of each key.

    The events are expected in chronological order. Restricted keys keep a
    redacted placeholder instead of any actual value.
    """
    current: dict[str, Any] = {}
    for event in events:
        current[event["key"]] = (
            REDACTED_VALUE if event["restricted"] else event["value"]
        )
    return current


def _default_report_builder(**kwargs) -> dict:
    """
    Default inspect report builder.

    Accept the kwargs passed inside `inspect_settings` and returns a dict with
    {header, current, history} as top-level keys.
    """
    return {
        "header": {
            "env_filter": str(kwargs.get("env")),
            "key_filter": str(kwargs.get("key")),
            "new_first": str(kwargs.get("new_first")),
            "history_limit": str(kwargs.get("history_limit")),
            "include_internal": str(kwargs.get("include_internal")),
        },
        "current": kwargs.get("current"),
        "history": kwargs.get("history"),
    }


def get_history(
    obj: Settings | LazySettings,
    key: str | None = None,
    *,
    filter_callable: Callable[[SourceMetadata], bool] | None = None,
    include_internal: bool = False,
    history_limit: int | None = None,
) -> list[dict]:
    """
    Gets data from `settings.loaded_by_loaders` in order of loading with
    optional filtering options.

    Returns a list of dict in new-first order, where the dict contains the
    data and it's source metadata.

    :param obj: Setting object which contain the data
    :param key: Key path to desired key. Use all if not provided
    :param filter_callable: Takes SourceMetadata and returns a boolean
    :param include_internal: If True, include internal loaders (e.g. defaults).
        This has effect only if key is not provided.
    history_limit: limits how many entries are shown

    Example:
        >>> settings = Dynaconf(...)
        >>> _get_history(settings)
        [
            {
                "loader": "yaml"
                "identifier": "path/to/file.yml"
                "env": "default"
                "data": {"foo": 123, "spam": "eggs"}
            },
            ...
        ]
    """
    if filter_callable is None:
        filter_callable = lambda x: True  # noqa

    sep = obj.get("NESTED_SEPARATOR_FOR_DYNACONF", "__")

    # trigger key based hooks
    if key:
        obj.get(key)  # noqa

    internal_identifiers = ["default_settings", "_root_path"]
    result = []
    for source_metadata, data in obj.loaded_by_loaders.items():
        # filter by source_metadata
        if filter_callable(source_metadata) is False:
            continue

        # filter by internal identifiers
        if (
            not key
            and include_internal is False
            and source_metadata.identifier in internal_identifiers
        ):
            continue  # skip: internal loaders

        # filter by key path
        try:
            data = _get_data_by_key(data, key, sep=sep) if key else data
        except KeyError:
            continue  # skip: source doesn't contain the requested key

        # Normalize output
        data = _ensure_serializable(data)
        result.append({**source_metadata._asdict(), "value": data})

    if key and not result:
        # Key may be set in obj but history not tracked
        if (data := obj.get(key, empty)) is not empty:
            generic_source_metadata = SourceMetadata(
                loader="undefined",
                identifier="undefined",
            )
            data = _ensure_serializable(data)
            result.append({**generic_source_metadata._asdict(), "value": data})

        # Raise if still not found
        if key and not result:
            raise KeyNotFoundError(f"The requested key was not found: {key!r}")

    if history_limit:
        result = result[:history_limit]

    return result


def _ensure_serializable(data: DataList | DataDict) -> dict | list:
    """
    Converts box dict or list types to regular python dict or list
    Bypasses other values.
    {
        "foo": [1,2,3, {"a": "A", "b": "B"}],
        "bar": {"a": "A", "b": [1,2,3]},
    }
    """
    if isinstance(data, (DataList, list)):
        return [_ensure_serializable(v) for v in data]
    elif isinstance(data, (DataDict, dict)):
        return {
            k: _ensure_serializable(v)
            for k, v in data.items()  # type: ignore
        }
    else:
        return data if isinstance(data, (int, bool, float)) else str(data)


def _get_data_by_key(
    data: dict,
    key_dotted_path: str,
    default: Any = None,
    sep="__",
) -> Any:
    """
    Returns value found in data[key] using dot-path str (e.g, "path.to.key").
    Raises KeyError if not found
    """
    if not isinstance(data, DataDict):
        data = DataDict(data)  # DataDict can handle insensitive keys

    if sep in key_dotted_path:
        key_dotted_path = key_dotted_path.replace(sep, ".")

    def handle_repr(value):
        # lazy values shouldnt be evaluated for inspecting
        if isinstance(value, Lazy):
            return value._dynaconf_encode()
        return value

    def traverse_data(data, path):
        # transform `a.b.c` in successive calls to `data['a']['b']['c']`
        path = path.split(".")
        root_key, nested_keys = path[0], path[1:]
        result = data.get(root_key, bypass_eval=True)
        for key in nested_keys:
            result = handle_repr(result.get(key, bypass_eval=True))
        return result

    try:
        return traverse_data(data, key_dotted_path)
    except (KeyError, AttributeError):
        if not default:
            raise KeyError(f"Path not found in data: {key_dotted_path!r}")
        return default


def get_debug_info(
    settings: Settings | LazySettings,
    verbosity: int = 0,
    key: str | None = None,
) -> dict:
    """Returns a dict with debug info about the settings object"""
    config = settings.__core__.config

    if key:
        verbosity = 2

    def filter_by_key(data: dict) -> dict:
        """If key is not None, filter dict keeping only the key"""
        if key and data:
            try:
                return {key: _get_data_by_key(data, key)}
            except KeyError:
                return {}
        return data

    def build_loading_history() -> list[dict]:
        _data = []
        for (
            source_metadata,
            source_data,
        ) in settings.loaded_by_loaders.items():
            _real_data = filter_by_key(source_data)
            if verbosity == 0:
                _data.append(
                    {
                        "loader": source_metadata.loader,
                        "identifier": source_metadata.identifier,
                        "data": len(_real_data),
                    }
                )
            elif verbosity == 1:
                _data.append(
                    {
                        "loader": source_metadata.loader,
                        "identifier": source_metadata.identifier,
                        "data": list(_real_data.keys()),
                    }
                )
            else:
                _data.append(
                    {
                        "loader": source_metadata.loader,
                        "identifier": source_metadata.identifier,
                        "data": _real_data,
                    }
                )
        return _data

    def build_loaded_hooks():
        _data = []
        for hook, hook_data in config.loaded_hooks.items():
            _real_data = filter_by_key(hook_data.get("post", {})) or {}
            if verbosity == 0:
                _data.append(
                    {
                        "hook": str(hook),
                        "data": len(_real_data),
                    }
                )
            elif verbosity == 1:
                _data.append(
                    {
                        "hook": str(hook),
                        "data": list(_real_data.keys()),
                    }
                )
            else:
                _data.append(
                    {
                        "hook": str(hook),
                        "data": _real_data,
                    }
                )
        return _data

    data = {
        "versions": {
            "dynaconf": version("dynaconf"),
        },
        "root_path": settings._root_path,
        "validators": [str(v) for v in settings.validators],
        "core_loaders": config.loaders,
        "loaded_files": config.loaded_files,
        "history": build_loading_history(),
        "post_hooks": [str(h) for h in config.post_hooks],
        "loaded_hooks": build_loaded_hooks(),
    }
    for name in ["django", "flask", "fastapi", "starlette"]:
        with suppress(PackageNotFoundError):
            data["versions"][name] = version(name)

    if settings.get("ENVIRONMENTS_FOR_DYNACONF"):
        environments = settings.get("ENVIRONMENTS_FOR_DYNACONF")
        if isinstance(environments, (list, tuple)):
            data["environments"] = list(environments)
        else:
            data["environments"] = environments
        data["loaded_envs"] = settings.loaded_envs

    if key:
        data["current"] = {key: settings.get(key)}
    return data


def print_debug_info(
    settings: Settings | LazySettings,
    *,
    dumper: DumperPreset | DumperType | None = None,
    verbosity: int = 0,
    key: str | None = None,
):
    """Calls dumper with settings debug info"""
    dumper = dumper or "yaml"
    if isinstance(dumper, str):
        dumper = builtin_dumpers.get(dumper)
        if dumper is None:
            raise OutputFormatError(
                f"The desired format is not available: {dumper!r}"
            )

    data = get_debug_info(settings, verbosity, key)
    dumper(data, sys.stdout)
