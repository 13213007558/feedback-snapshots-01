from __future__ import annotations

import functools
import itertools
import json
import textwrap
from collections.abc import Callable
from collections.abc import Sequence

import cfgv
import yaml
from yaml.nodes import ScalarNode

from pre_commit import git
from pre_commit.clientlib import InvalidConfigError
from pre_commit.clientlib import load_config_contents
from pre_commit.execution_plan import compute_execution_plan
from pre_commit.execution_plan import diff_execution_plans
from pre_commit.execution_plan import format_plan_diff
from pre_commit.execution_plan import PlanDiff
from pre_commit.execution_plan import PlanEntry
from pre_commit.store import Store
from pre_commit.yaml import yaml_compose
from pre_commit.yaml import yaml_load
from pre_commit.yaml_rewrite import MappingKey
from pre_commit.yaml_rewrite import MappingValue
from pre_commit.yaml_rewrite import match
from pre_commit.yaml_rewrite import SequenceItem


def _is_header_line(line: str) -> bool:
    return line.startswith(('#', '---')) or not line.strip()


def _migrate_map(contents: str) -> str:
    if isinstance(yaml_load(contents), list):
        # Find the first non-header line
        lines = contents.splitlines(True)
        i = 0
        # Only loop on non empty configuration file
        while i < len(lines) and _is_header_line(lines[i]):
            i += 1

        header = ''.join(lines[:i])
        rest = ''.join(lines[i:])

        # If they are using the "default" flow style of yaml, this operation
        # will yield a valid configuration
        try:
            trial_contents = f'{header}repos:\n{rest}'
            yaml_load(trial_contents)
            contents = trial_contents
        except yaml.YAMLError:
            contents = f'{header}repos:\n{textwrap.indent(rest, " " * 4)}'

    return contents


def _preserve_style(n: ScalarNode, *, s: str) -> str:
    style = n.style or ''
    return f'{style}{s}{style}'


def _fix_stage(n: ScalarNode) -> str:
    return _preserve_style(n, s=f'pre-{n.value}')


def _migrate_composed(contents: str) -> str:
    tree = yaml_compose(contents)
    rewrites: list[tuple[ScalarNode, Callable[[ScalarNode], str]]] = []

    # sha -> rev
    sha_to_rev_replace = functools.partial(_preserve_style, s='rev')
    sha_to_rev_matcher = (
        MappingValue('repos'),
        SequenceItem(),
        MappingKey('sha'),
    )
    for node in match(tree, sha_to_rev_matcher):
        rewrites.append((node, sha_to_rev_replace))

    # python_venv -> python
    language_matcher = (
        MappingValue('repos'),
        SequenceItem(),
        MappingValue('hooks'),
        SequenceItem(),
        MappingValue('language'),
    )
    python_venv_replace = functools.partial(_preserve_style, s='python')
    for node in match(tree, language_matcher):
        if node.value == 'python_venv':
            rewrites.append((node, python_venv_replace))

    # stages rewrites
    default_stages_matcher = (MappingValue('default_stages'), SequenceItem())
    default_stages_match = match(tree, default_stages_matcher)
    hook_stages_matcher = (
        MappingValue('repos'),
        SequenceItem(),
        MappingValue('hooks'),
        SequenceItem(),
        MappingValue('stages'),
        SequenceItem(),
    )
    hook_stages_match = match(tree, hook_stages_matcher)
    for node in itertools.chain(default_stages_match, hook_stages_match):
        if node.value in {'commit', 'push', 'merge-commit'}:
            rewrites.append((node, _fix_stage))

    rewrites.sort(reverse=True, key=lambda nf: nf[0].start_mark.index)

    src_parts = []
    end: int | None = None
    for node, func in rewrites:
        src_parts.append(contents[node.end_mark.index:end])
        src_parts.append(func(node))
        end = node.start_mark.index
    src_parts.append(contents[:end])
    src_parts.reverse()
    return ''.join(src_parts)


def _migrate_contents(contents: str) -> str:
    return _migrate_composed(_migrate_map(contents))


def _validate_contents(contents: str, config_file: str) -> None:
    with cfgv.reraise_as(InvalidConfigError):
        with cfgv.validate_context(f'File {config_file}'):
            try:
                yaml_load(contents)
            except Exception as e:
                raise cfgv.ValidationError(str(e))


def _file_universe(
        files: Sequence[str] | None,
        all_files: bool,
) -> Sequence[str]:
    if files:
        return files
    elif all_files:
        return git.get_all_files()
    else:
        return git.get_staged_files()


def _selected_stages(
        hook_stages: Sequence[str] | None,
) -> tuple[str, ...] | None:
    return tuple(hook_stages) if hook_stages else None


def _plan(
        config_file: str,
        contents: str,
        files: Sequence[str] | None,
        all_files: bool,
        stages: Sequence[str] | None,
        store: Store | None,
) -> tuple[PlanEntry, ...]:
    # a top-level list is the legacy format; wrapping it is a structural
    # change which the execution plan must see through
    config = load_config_contents(_migrate_map(contents), config_file)
    return compute_execution_plan(
        config,
        store or Store(),
        _file_universe(files, all_files),
        stages=_selected_stages(stages),
    )


def diff_to_json(diff: PlanDiff) -> dict[str, object]:
    def _entry(entry: PlanEntry) -> dict[str, object]:
        return {
            'stage': entry.stage,
            'repo': entry.src,
            'id': entry.id,
            'alias': entry.alias,
            'runs': entry.runs,
            'matched_files': list(entry.matched),
            'received_files': list(entry.received),
        }

    return {
        'removed': [_entry(entry) for entry in diff.removed],
        'added': [_entry(entry) for entry in diff.added],
        'changed': [
            {'before': _entry(before), 'after': _entry(after)}
            for before, after in diff.changed
        ],
    }


def migrate_config(
        config_file: str,
        quiet: bool = False,
        *,
        check: bool = False,
        against: str | None = None,
        files: Sequence[str] | None = None,
        all_files: bool = False,
        hook_stages: Sequence[str] | None = None,
        use_json: bool = False,
        store: Store | None = None,
) -> int:
    with open(config_file) as f:
        orig_contents = contents = f.read()

    _validate_contents(orig_contents, config_file)

    if check or against is not None:
        if against is not None:
            with open(against) as f:
                against_contents = f.read()
            _validate_contents(against_contents, against)
            before = _plan(
                against, against_contents, files, all_files, hook_stages,
                store,
            )
            after = _plan(
                config_file, orig_contents, files, all_files, hook_stages,
                store,
            )
            description = f'`{config_file}` against `{against}`'
        else:
            before = _plan(
                config_file, orig_contents, files, all_files, hook_stages,
                store,
            )
            after = _plan(
                config_file, _migrate_contents(orig_contents), files,
                all_files, hook_stages, store,
            )
            description = f'`{config_file}` after migration'

        diff = diff_execution_plans(before, after)
        if use_json:
            print(json.dumps(diff_to_json(diff), indent=2, sort_keys=True))
        elif diff.empty:
            if not quiet:
                print(f'Execution plan is unchanged: {description}.')
        else:
            print(f'Execution plan differs: {description}')
            for line in format_plan_diff(diff):
                print(line)

        return 0 if diff.empty else 1

    contents = _migrate_contents(contents)

    if contents != orig_contents:
        with open(config_file, 'w') as f:
            f.write(contents)

        print('Configuration has been migrated.')
    elif not quiet:
        print('Configuration is already migrated.')
    return 0
