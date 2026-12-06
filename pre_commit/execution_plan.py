from __future__ import annotations

import json
from collections.abc import Iterable
from collections.abc import Mapping
from collections.abc import Sequence
from typing import Any
from typing import NamedTuple

from pre_commit import clientlib
from pre_commit.commands.run import Classifier
from pre_commit.hook import Hook
from pre_commit.repository import all_hooks
from pre_commit.store import Store


# these stages never receive filenames from git
_NO_FILE_STAGES = frozenset((
    'post-checkout', 'post-commit', 'post-merge', 'post-rewrite',
    'pre-rebase',
))
# these stages receive a commit message file rather than tracked files
_MSG_STAGES = frozenset(('commit-msg', 'prepare-commit-msg'))


class PlanEntry(NamedTuple):
    """The work a single hook would do during one git stage.

    ``matched`` is every file the hook's filters select.  ``received`` is the
    set of filenames which would actually be passed to the hook (it is empty
    when ``pass_filenames`` is false).  ``runs`` is false when the hook would
    be skipped because there are no matching files and it is not
    ``always_run``.
    """
    stage: str
    src: str
    id: str
    alias: str
    name: str
    occurrence: int
    runs: bool
    matched: tuple[str, ...]
    received: tuple[str, ...]

    @property
    def key(self) -> tuple[str, str, str, str, int]:
        return (self.stage, self.src, self.id, self.alias, self.occurrence)

    @property
    def label(self) -> str:
        if self.alias:
            return f'{self.src} => {self.id} (alias {self.alias})'
        else:
            return f'{self.src} => {self.id}'

    @property
    def behavior(self) -> tuple[bool, tuple[str, ...], tuple[str, ...]]:
        return (self.runs, self.matched, self.received)


class PlanDiff(NamedTuple):
    removed: tuple[PlanEntry, ...]
    added: tuple[PlanEntry, ...]
    changed: tuple[tuple[PlanEntry, PlanEntry], ...]

    @property
    def empty(self) -> bool:
        return not (self.removed or self.added or self.changed)


def _hook_occurrences(hooks: Iterable[Hook]) -> list[tuple[int, Hook]]:
    occurrences: dict[tuple[str, str, str], int] = {}
    ret = []
    for hook in hooks:
        key = (hook.src, hook.id, hook.alias)
        occurrence = occurrences.get(key, 0)
        occurrences[key] = occurrence + 1
        ret.append((occurrence, hook))
    return ret


def stage_filenames(
        stage: str,
        filenames: Mapping[str, Sequence[str]] | Sequence[str],
) -> Sequence[str]:
    """The git-derived file universe for a stage.

    A mapping explicitly supplies the files for each stage (as a real git
    event would).  A plain sequence is the universe for file-based stages;
    stages which receive no filenames (or a commit message) get none.
    """
    if isinstance(filenames, Mapping):
        return filenames.get(stage, ())
    elif stage in _NO_FILE_STAGES or stage in _MSG_STAGES:
        return ()
    else:
        return filenames


def compute_execution_plan(
        config: dict[str, Any],
        store: Store,
        filenames: Mapping[str, Sequence[str]] | Sequence[str],
        stages: Sequence[str] | None = None,
) -> tuple[PlanEntry, ...]:
    """Compute what would run for each stage without executing any hooks.

    The plan is derived from the same ``all_hooks`` expansion used by
    ``pre-commit run``: repository manifest values, explicit hook overrides
    and top-level ``default_stages`` are all resolved before the plan is
    produced.  Files are selected with the same ``Classifier`` used at run
    time, so intentional ``files`` / ``exclude`` / ``types`` filters are
    preserved.
    """
    if stages is None:
        stages = clientlib.STAGES

    hooks = all_hooks(config, store)
    hook_occurrences = _hook_occurrences(hooks)

    classifiers: dict[str, Classifier] = {}
    for stage in stages:
        classifiers[stage] = Classifier.from_config(
            stage_filenames(stage, filenames),
            config['files'],
            config['exclude'],
        )

    entries = []
    for stage in stages:
        classifier = classifiers[stage]
        for occurrence, hook in hook_occurrences:
            if stage not in hook.stages:
                continue

            matched = tuple(sorted(classifier.filenames_for_hook(hook)))
            runs = hook.always_run or bool(matched)
            received = matched if hook.pass_filenames else ()
            entries.append(
                PlanEntry(
                    stage=stage,
                    src=hook.src,
                    id=hook.id,
                    alias=hook.alias,
                    name=hook.name,
                    occurrence=occurrence,
                    runs=runs,
                    matched=matched,
                    received=received,
                ),
            )

    return tuple(entries)


def diff_execution_plans(
        before: Sequence[PlanEntry],
        after: Sequence[PlanEntry],
) -> PlanDiff:
    before_by_key = {entry.key: entry for entry in before}
    after_by_key = {entry.key: entry for entry in after}

    ordered_keys = sorted(before_by_key.keys() | after_by_key.keys(), key=repr)

    removed = tuple(
        before_by_key[key] for key in ordered_keys
        if key not in after_by_key
    )
    added = tuple(
        after_by_key[key] for key in ordered_keys
        if key not in before_by_key
    )
    changed = tuple(
        (before_by_key[key], after_by_key[key])
        for key in ordered_keys
        if key in before_by_key
        if key in after_by_key
        if before_by_key[key].behavior != after_by_key[key].behavior
    )
    return PlanDiff(removed=removed, added=added, changed=changed)


def _format_files(files: Sequence[str]) -> str:
    return json.dumps(list(files), ensure_ascii=False)


def format_plan_diff(diff: PlanDiff) -> list[str]:
    lines = []

    for entry in diff.removed:
        lines.append(
            f'- stage `{entry.stage}` hook `{entry.label}`: removed '
            f'(received files {_format_files(entry.received)})',
        )
    for entry in diff.added:
        lines.append(
            f'+ stage `{entry.stage}` hook `{entry.label}`: added '
            f'(received files {_format_files(entry.received)})',
        )
    for before, after in diff.changed:
        lines.append(f'~ stage `{before.stage}` hook `{before.label}`:')
        if before.runs != after.runs:
            lines.append(f'    runs: {before.runs} -> {after.runs}')
        if before.matched != after.matched:
            lines.append(
                f'    matched files: {_format_files(before.matched)} -> '
                f'{_format_files(after.matched)}',
            )
        if before.received != after.received:
            lines.append(
                f'    received files: {_format_files(before.received)} -> '
                f'{_format_files(after.received)}',
            )

    return lines
