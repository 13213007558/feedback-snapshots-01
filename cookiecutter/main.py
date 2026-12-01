"""
Main entry point for the `cookiecutter` command.

The code in this module is also a good example of how to use Cookiecutter as a
library rather than a script.
"""

from __future__ import annotations

import logging
import os
import sys
from collections import OrderedDict
from collections.abc import Collection
from copy import copy
from pathlib import Path
from typing import Any

from cookiecutter.config import get_user_config
from cookiecutter.exceptions import (
    InvalidModeException,
    ReplayValuesMissingException,
)
from cookiecutter.generate import (
    apply_overwrites_to_context,
    generate_context,
    generate_files,
)
from cookiecutter.hooks import run_pre_prompt_hook
from cookiecutter.prompt import (
    choose_nested_template,
    prompt_for_config,
    render_variable,
)
from cookiecutter.replay import dump, is_retained, load
from cookiecutter.repository import determine_repo_dir
from cookiecutter.utils import create_env_with_context, rmtree

logger = logging.getLogger(__name__)


def cookiecutter(
    template: str,
    checkout: str | None = None,
    no_input: bool = False,
    extra_context: dict[str, Any] | None = None,
    replay: bool | str | None = None,
    overwrite_if_exists: bool = False,
    output_dir: str = '.',
    config_file: str | None = None,
    default_config: bool = False,
    password: str | None = None,
    directory: str | None = None,
    skip_if_file_exists: bool = False,
    accept_hooks: bool = True,
    keep_project_on_failure: bool = False,
    replay_keep_fields: Collection[str] | None = None,
    replay_exclude_fields: Collection[str] | None = None,
) -> str:
    """
    Run Cookiecutter just as if using it from the command line.

    :param template: A directory containing a project template directory,
        or a URL to a git repository.
    :param checkout: The branch, tag or commit ID to checkout after clone.
    :param no_input: Do not prompt for user input.
        Use default values for template parameters taken from `cookiecutter.json`, user
        config and `extra_dict`. Force a refresh of cached resources.
    :param extra_context: A dictionary of context that overrides default
        and user configuration.
    :param replay: Do not prompt for input, instead read from saved json. If
        ``True`` read from the ``replay_dir``.
        if it exists
    :param overwrite_if_exists: Overwrite the contents of the output directory
        if it exists.
    :param output_dir: Where to output the generated project dir into.
    :param config_file: User configuration file path.
    :param default_config: Use default values rather than a config file.
    :param password: The password to use when extracting the repository.
    :param directory: Relative path to a cookiecutter template in a repository.
    :param skip_if_file_exists: Skip the files in the corresponding directories
        if they already exist.
    :param accept_hooks: Accept pre and post hooks if set to `True`.
    :param keep_project_on_failure: If `True` keep generated project directory even when
        generation fails
    :param replay_keep_fields: Optional allowlist of template variables that may be
        saved to and reused from the replay file. ``None`` keeps the historical
        behavior of retaining every variable.
    :param replay_exclude_fields: Optional denylist of template variables that must
        never be saved to or reused from a replay file. It takes precedence over
        ``replay_keep_fields`` and also removes matching values from replay files
        written by older Cookiecutter versions.
    """
    config_dict = get_user_config(
        config_file=config_file,
        default_config=default_config,
    )
    if replay_keep_fields is None:
        replay_keep_fields = config_dict.get('replay_keep_fields')
    if replay_exclude_fields is None:
        replay_exclude_fields = config_dict.get('replay_exclude_fields')
    replay_policy = replay_keep_fields is not None or replay_exclude_fields is not None

    if (
        replay
        and ((no_input is not False) or (extra_context is not None))
        and not replay_policy
    ):
        err_msg = (
            "You can not use both replay and no_input or extra_context "
            "at the same time."
        )
        raise InvalidModeException(err_msg)
    base_repo_dir, cleanup_base_repo_dir = determine_repo_dir(
        template=template,
        abbreviations=config_dict['abbreviations'],
        clone_to_dir=config_dict['cookiecutters_dir'],
        checkout=checkout,
        no_input=no_input,
        password=password,
        directory=directory,
    )
    repo_dir, cleanup = base_repo_dir, cleanup_base_repo_dir
    # Run pre_prompt hook
    repo_dir = str(run_pre_prompt_hook(base_repo_dir)) if accept_hooks else repo_dir
    # Always remove temporary dir if it was created
    cleanup = repo_dir != base_repo_dir

    import_patch = _patch_import_path_for_repo(repo_dir)
    template_name = os.path.basename(os.path.abspath(repo_dir))
    if replay:
        with import_patch:
            if isinstance(replay, bool):
                replay_path, replay_name = config_dict['replay_dir'], template_name
            else:
                replay_path, replay_name = os.path.split(os.path.splitext(replay)[0])
                template_name = replay_name
            context_from_replayfile = load(
                replay_path,
                replay_name,
                keep_fields=replay_keep_fields,
                exclude_fields=replay_exclude_fields,
            )

    context_file = os.path.join(repo_dir, 'cookiecutter.json')
    logger.debug('context_file is %s', context_file)

    if replay:
        template_context = generate_context(
            context_file=context_file,
            default_context=config_dict['default_context'],
            extra_context=None,
        )
        logger.debug('replayfile context: %s', context_from_replayfile)
        replayed_values = context_from_replayfile['cookiecutter']
        # Start from the current template so newly added variables still have
        # their defaults, then let retained replay values take precedence.
        merged_values = OrderedDict(template_context['cookiecutter'])
        merged_values.update(replayed_values)
        merged_values.pop('__prompts__', None)
        filtered_keys: set[str] = set()
        if replay_policy:
            filtered_keys = {
                key
                for key in replayed_values
                if not key.startswith('_')
                and not is_retained(key, replay_keep_fields, replay_exclude_fields)
            }
            for key in filtered_keys:
                # A filtered value must not leak in through a replay file
                # written before the retention policy existed.
                merged_values.pop(key, None)
        if extra_context:
            apply_overwrites_to_context(merged_values, extra_context)

        skipped_keys = set(extra_context or ())
        prompted_keys = {
            key
            for key in template_context['cookiecutter']
            if not key.startswith('_')
            and key not in skipped_keys
            and (key in filtered_keys or key not in replayed_values)
        }
        if replay_policy and no_input:
            missing_keys = prompted_keys | {
                key
                for key in filtered_keys
                if key not in merged_values and key not in skipped_keys
            }
            if missing_keys:
                raise ReplayValuesMissingException(sorted(missing_keys))

        private_keys = {
            key
            for key in template_context['cookiecutter']
            if key.startswith('_') and key not in replayed_values
        }
        items_for_prompting = {
            key: value
            for key, value in template_context['cookiecutter'].items()
            if key in prompted_keys or key in private_keys
        }
        context_for_prompting = {'cookiecutter': items_for_prompting}
        context = {'cookiecutter': merged_values}
        if replay_policy:
            context['_cookiecutter'] = context_from_replayfile.get(
                '_cookiecutter',
                {
                    key: value
                    for key, value in merged_values.items()
                    if not key.startswith('_')
                },
            )
        else:
            # Historical behavior: the saved copy mirrors the replayed values
            # that were used for this run.
            context['_cookiecutter'] = {
                key: value
                for key, value in replayed_values.items()
                if not key.startswith('_')
            }
        logger.debug('prompting context: %s', context_for_prompting)
    else:
        context = generate_context(
            context_file=context_file,
            default_context=config_dict['default_context'],
            extra_context=extra_context,
        )
        context_for_prompting = context
        # Keep the raw template options for templates that inspect them. This
        # must snapshot the template defaults before prompting.
        context['_cookiecutter'] = {
            key: value
            for key, value in context['cookiecutter'].items()
            if not key.startswith('_')
        }
    # prompt the user to manually configure at the command line.
    # except when 'no-input' flag is set

    with import_patch:
        if {"template", "templates"} & set(context["cookiecutter"].keys()):
            nested_template = choose_nested_template(context, repo_dir, no_input)
            return cookiecutter(
                template=nested_template,
                checkout=checkout,
                no_input=no_input,
                extra_context=extra_context,
                replay=replay,
                overwrite_if_exists=overwrite_if_exists,
                output_dir=output_dir,
                config_file=config_file,
                default_config=default_config,
                password=password,
                directory=directory,
                skip_if_file_exists=skip_if_file_exists,
                accept_hooks=accept_hooks,
                keep_project_on_failure=keep_project_on_failure,
                replay_keep_fields=replay_keep_fields,
                replay_exclude_fields=replay_exclude_fields,
            )
        if context_for_prompting['cookiecutter']:
            context['cookiecutter'].update(
                prompt_for_config(
                    context_for_prompting,
                    no_input,
                    base_context=context['cookiecutter'],
                )
            )
        if replay and replay_policy:
            _refresh_replay_dependents(
                template_context['cookiecutter'],
                context['cookiecutter'],
                prompted_keys | set(extra_context or ()),
            )

    logger.debug('context is %s', context)

    # include template dir or url in the context dict
    context['cookiecutter']['_template'] = template

    # include output+dir in the context dict
    context['cookiecutter']['_output_dir'] = os.path.abspath(output_dir)

    # include repo dir or url in the context dict
    context['cookiecutter']['_repo_dir'] = f"{repo_dir}"

    # include checkout details in the context dict
    context['cookiecutter']['_checkout'] = checkout

    dump(
        config_dict['replay_dir'],
        template_name,
        context,
        keep_fields=replay_keep_fields,
        exclude_fields=replay_exclude_fields,
    )

    # Create project from local context and project template.
    with import_patch:
        result = generate_files(
            repo_dir=repo_dir,
            context=context,
            overwrite_if_exists=overwrite_if_exists,
            skip_if_file_exists=skip_if_file_exists,
            output_dir=output_dir,
            accept_hooks=accept_hooks,
            keep_project_on_failure=keep_project_on_failure,
        )

    # Cleanup (if required)
    if cleanup:
        rmtree(repo_dir)
    if cleanup_base_repo_dir:
        rmtree(base_repo_dir)
    return result


def _references_variable(raw: Any, name: str) -> bool:
    """Return whether a raw template value refers to *name* in the context."""
    if isinstance(raw, dict):
        return any(
            _references_variable(key, name) or _references_variable(value, name)
            for key, value in raw.items()
        )
    if isinstance(raw, list):
        return any(_references_variable(value, name) for value in raw)
    if not isinstance(raw, str):
        return False
    return (
        f'cookiecutter.{name}' in raw
        or f"cookiecutter['{name}']" in raw
        or f'cookiecutter["{name}"]' in raw
    )


def _refresh_replay_dependents(
    template_values: dict[str, Any],
    resolved_values: dict[str, Any],
    changed_keys: Collection[str],
) -> None:
    """Re-render retained defaults that depend on values entered again.

    A retained replay value is normally reused. When a value the policy
    filtered out is entered interactively (or explicitly overridden), any
    retained field whose default expression refers to that value must be
    rendered again so the project and the new replay file stay consistent.
    """
    if not changed_keys:
        return
    context = {'cookiecutter': resolved_values}
    env = create_env_with_context(context)
    for key, raw in template_values.items():
        if key.startswith('_') or key not in resolved_values:
            continue
        if isinstance(raw, (dict, list, bool)) or isinstance(
            resolved_values[key], (dict, list, bool)
        ):
            # Choice, boolean and dictionary values are fully resolved by the
            # caller or prompt loop; do not turn them back into raw defaults.
            continue
        if not any(_references_variable(raw, changed) for changed in changed_keys):
            continue
        try:
            resolved_values[key] = render_variable(env, raw, resolved_values)
        except Exception:
            logger.debug('Unable to re-render dependent replay value %s', key)


class _patch_import_path_for_repo:  # noqa: N801
    def __init__(self, repo_dir: Path | str) -> None:
        self._repo_dir = f"{repo_dir}" if isinstance(repo_dir, Path) else repo_dir

    def __enter__(self) -> None:
        self._path = copy(sys.path)
        sys.path.append(self._repo_dir)

    def __exit__(self, _type, _value, _traceback):  # type: ignore[no-untyped-def]
        sys.path = self._path
