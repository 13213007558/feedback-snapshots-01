"""Transactional default values and their provenance.

JSON schema ``default`` values are applied while a document is being validated.
A value inserted by a subschema that is only being tried out (``anyOf``,
``oneOf``, ``if``, ``not``, ``contains``, ``propertyNames``) must not survive if
that subschema is rejected.  Likewise a document that fails validation as a
whole must be left as the caller supplied it, so that an importer can keep
editing the original input.

``DefaultTracker`` is the small runtime object generated validators use for
that bookkeeping.  It also keeps enough information about every applied default
to explain which schema rule and which conditional branch supplied the value.
"""

from dataclasses import dataclass
from typing import Any


@dataclass
class _Applied:
    """One applied default, tagged with the container it was written into."""

    container: Any
    key: Any
    value: Any
    rule: str
    schema: str
    schema_version: str | None
    branch: str | None
    priority: int
    previous_existed: bool = False
    previous_value: Any = None
    previous_entry: '_Applied | None' = None


class DefaultTracker:
    """Journal of applied defaults that can be rolled back to a checkpoint.

    ``mark()`` returns a checkpoint and ``rollback_to()`` undoes every default
    written after it.  ``enter()`` / ``leave()`` are used by each generated
    validation function: a failing function rolls its own writes back, and only
    the outermost successful call discards the undo log.
    """

    def __init__(self, schema_version: str | None = None) -> None:
        self.schema_version = schema_version
        # Winning entry per slot: (id(container), key-or-index).
        self._active: dict[tuple[int, Any], _Applied] = {}
        self._order: list[tuple[int, Any]] = []
        # Undo log of applied entries, newest last.
        self._undo: list[_Applied] = []
        # Conditional branch context: labels of the branches currently taken.
        self._branches: list[str] = []
        # Nesting depth of generated validation functions currently running.
        self._depth = 0

    # -- transaction -----------------------------------------------------

    def enter(self) -> int:
        self._depth += 1
        return len(self._undo)

    def leave(self, mark: int, success: bool) -> None:
        if not success:
            self.rollback_to(mark)
        self._depth -= 1
        if self._depth == 0 and success:
            self._undo.clear()

    def mark(self) -> int:
        return len(self._undo)

    def rollback_to(self, mark: int) -> None:
        while len(self._undo) > mark:
            entry = self._undo.pop()
            slot = (id(entry.container), entry.key)
            if slot in self._active and self._active[slot] is entry:
                if entry.previous_entry is not None:
                    # The value was overridden by a more specific branch.
                    entry.container[entry.key] = entry.previous_value
                    self._active[slot] = entry.previous_entry
                else:
                    if isinstance(entry.container, list):
                        # Defaults appended to arrays are always at the tail.
                        if entry.key == len(entry.container) - 1:
                            entry.container.pop()
                    elif entry.previous_existed:
                        entry.container[entry.key] = entry.previous_value
                    else:
                        del entry.container[entry.key]
                    if slot in self._order:
                        self._order.remove(slot)
                    del self._active[slot]
            elif entry.previous_entry is not None and slot not in self._active:
                # The override itself was later rolled back; recover the older
                # record without touching the container.
                self._active[slot] = entry.previous_entry

    def rollback(self) -> None:
        self.rollback_to(0)

    def commit(self) -> None:
        self._undo.clear()

    # -- conditional branch context -------------------------------------

    def push_branch(self, label: str) -> int:
        self._branches.append(label)
        return len(self._branches) - 1

    def pop_branch(self, mark: int) -> None:
        del self._branches[mark:]

    @property
    def branch(self) -> str | None:
        return '.'.join(self._branches) if self._branches else None

    @property
    def priority(self) -> int:
        return len(self._branches)

    # -- applying defaults ----------------------------------------------

    def set_default(self, container: dict, key: Any, value: Any, *, rule: str, schema: str) -> bool:
        """Place ``value`` under ``key`` unless the caller supplied a value.

        A default applied inside a taken conditional branch is more specific
        than an outer default, so it may replace the outer value.  A value that
        came from the input is never overwritten.
        """
        slot = (id(container), key)
        existing = self._active.get(slot)
        if key in container:
            if existing is None or self.priority <= existing.priority:
                return False
            entry = _Applied(
                container, key, value, rule, schema, self.schema_version,
                self.branch, self.priority,
                previous_existed=True,
                previous_value=container[key],
                previous_entry=existing,
            )
            container[key] = value
            self._undo.append(entry)
            self._active[slot] = entry
            return True

        entry = _Applied(
            container, key, value, rule, schema, self.schema_version,
            self.branch, self.priority,
        )
        container[key] = value
        self._undo.append(entry)
        self._active[slot] = entry
        self._order.append(slot)
        return True

    def append_default(self, container: list, value: Any, *, rule: str, schema: str) -> bool:
        """Append a default value to an array, journalled like a dict default."""
        entry = _Applied(
            container, len(container), value, rule, schema, self.schema_version,
            self.branch, self.priority,
        )
        container.append(value)
        self._undo.append(entry)
        slot = (id(container), entry.key)
        self._active[slot] = entry
        self._order.append(slot)
        return True

    # -- reports ---------------------------------------------------------

    @property
    def applied(self) -> tuple[_Applied, ...]:
        """The defaults that are currently part of the document, in order."""
        return tuple(self._active[slot] for slot in self._order if slot in self._active)

    def report(self, root: Any = None) -> list[dict[str, Any]]:
        """Provenance records for the defaults in the document.

        ``root`` is the validated document.  When given, each record's path is
        resolved by object identity, so defaults inside arrays, pattern
        properties and referenced subschemas show the real location in the
        input.  The schema rule that supplied the value is always reported.
        """
        locations = _container_locations(root) if root is not None else {}
        result = []
        for entry in self.applied:
            base = locations.get(id(entry.container))
            if base is None:
                path = None
            elif isinstance(entry.container, list):
                path = '{}[{}]'.format(base, entry.key)
            else:
                path = '{}.{}'.format(base, entry.key)
            result.append({
                'path': path,
                'input_path': base,
                'value': entry.value,
                'rule': entry.rule,
                'schema': entry.schema,
                'schema_version': entry.schema_version,
                'branch': entry.branch,
                'priority': entry.priority,
            })
        return result


def _container_locations(root: Any) -> dict[int, str]:
    """Map every dict/list in ``root`` to its ``data``-based path."""
    locations: dict[int, str] = {}
    stack = [(root, 'data')]
    while stack:
        node, path = stack.pop()
        locations[id(node)] = path
        if isinstance(node, dict):
            for key, value in node.items():
                stack.append((value, '{}.{}'.format(path, key)))
        elif isinstance(node, list):
            for index, value in enumerate(node):
                stack.append((value, '{}[{}]'.format(path, index)))
    return locations


def provenance_report(validator, data: Any, schema_version: str | None = None) -> list[dict[str, Any]]:
    """Validate ``data`` and return the provenance of the applied defaults.

    ``validator`` is the compiled check function and ``data`` is mutated exactly
    like in a normal validation call.  On failure the original exception is
    raised with the original input path and there is no report.

    ``schema_version`` labels this run when several historical schema versions
    are read with the same compiled validator.  The schema document that
    actually supplied every value is always part of the report, so structurally
    equal results can still be told apart.
    """
    if not isinstance(data, (dict, list)):
        return []
    if schema_version is None:
        schema_version = getattr(validator, 'schema_version', None)
    tracker = DefaultTracker(schema_version)
    validator(data, defaults=tracker)
    return tracker.report(data)
