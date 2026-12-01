from __future__ import annotations

from collections.abc import Iterable
from collections.abc import Iterator
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from typing import Callable
from typing import TYPE_CHECKING
from typing import Union

from ..operations import ops

if TYPE_CHECKING:
    from ..operations.ops import MigrateOperation
    from ..operations.ops import MigrationScript
    from ..runtime.migration import MigrationContext
    from ..script.revision import _GetRevArg


_CONSTRAINT_LABELS = {
    "unique": "unique constraint",
    "foreignkey": "foreign key",
    "primarykey": "primary key",
    "check": "check constraint",
}


@dataclass(frozen=True)
class MigrationObject:
    """A single object affected by a generated migration.

    Instances of this class are produced by
    :func:`.produce_approval_manifest` from the final operation
    directives, that is, after ``include_object`` filtering and after
    all :paramref:`.EnvironmentContext.configure.process_revision_directives`
    hooks - including :class:`.Rewriter` - have run.

    The fields are intentionally oriented towards an approval workflow
    rather than towards SQL generation.  ``type`` describes the kind of
    schema object, ``action`` describes what will happen to it, and
    ``schema`` / ``table_name`` / ``name`` locate it.  For a rename,
    ``name`` is the existing name and ``new_name`` is the destination.

    """

    type: str
    action: str
    schema: str | None = None
    table_name: str | None = None
    name: str | None = None
    new_name: str | None = None
    constraint_type: str | None = None
    op_type: str | None = None

    @property
    def key(self) -> tuple[Any, ...]:
        """Return a hashable identity for this object.

        Two :class:`.MigrationObject` instances that refer to the same
        object and action have the same key.  The key can be returned
        from an approval hook as an alternative to returning the
        :class:`.MigrationObject` instance itself.

        """
        return (
            self.type,
            self.action,
            self.schema,
            self.table_name,
            self.name,
            self.new_name,
            self.constraint_type,
        )

    def describe(self) -> str:
        """Return a short human readable description of this object."""

        schema_prefix = f"{self.schema}." if self.schema else ""
        table_prefix = (
            f"{schema_prefix}{self.table_name}." if self.table_name else ""
        )
        if self.type == "table" and self.action == "rename":
            return (
                f"rename table {schema_prefix}{self.name} "
                f"to {schema_prefix}{self.new_name}"
            )
        elif self.type == "column":
            target = table_prefix + (self.name or "")
            if self.new_name:
                return f"rename column {target} to {self.new_name}"
            return f"{self.action} column {target}"
        elif self.type == "constraint":
            constraint_type = self.constraint_type or "constraint"
            kind = _CONSTRAINT_LABELS.get(
                constraint_type, constraint_type
            )
            return (
                f"{self.action} {kind} {self.name!r} "
                f"on table {table_prefix.rstrip('.')}"
            )
        elif self.type == "index":
            return (
                f"{self.action} index {self.name!r} "
                f"on table {table_prefix.rstrip('.')}"
            )
        elif self.type == "table":
            return f"{self.action} table {schema_prefix}{self.name}"
        elif self.type == "table_comment":
            return f"{self.action} table comment on {table_prefix.rstrip('.')}"
        elif self.type == "sql":
            return "execute SQL"
        elif self.type == "data":
            return f"insert data into {table_prefix.rstrip('.')}"
        else:
            return f"{self.action} {self.type}"

    def __str__(self) -> str:
        return self.describe()


@dataclass(frozen=True)
class MigrationObjectManifest:
    """The final set of objects that a generated migration will touch.

    A manifest is handed to the
    :paramref:`.EnvironmentContext.configure.autogenerate_approval` hook
    once for an autogenerate run, after every operation rewriting hook
    has run and before any revision file is written.  Returning a false
    value from the hook aborts revision generation, so the ``versions/``
    directory is left untouched.

    The manifest iterates over :class:`.MigrationObject` instances in
    the order in which their operations will be rendered.  Duplicate
    entries are preserved, since two operations may legitimately apply
    to the same object.

    """

    objects: tuple[MigrationObject, ...]
    scripts: tuple[MigrationScript, ...] = ()

    def __iter__(self) -> Iterator[MigrationObject]:
        return iter(self.objects)

    def __len__(self) -> int:
        return len(self.objects)

    def __contains__(self, item: object) -> bool:
        return item in self.objects

    def keys(self) -> tuple[tuple[Any, ...], ...]:
        """Return the :attr:`.MigrationObject.key` for every object."""

        return tuple(obj.key for obj in self.objects)

    def describe(self) -> str:
        """Return a multi-line, human readable description of the set."""

        if not self.objects:
            return "(no schema objects)"
        return "\n".join(f"- {obj.describe()}" for obj in self.objects)

    def evaluate(
        self, decision: ApprovalDecision
    ) -> tuple[MigrationObject, ...]:
        """Return the objects rejected by an approval ``decision``.

        This is a convenience form of :func:`.evaluate_approval`.

        """

        return evaluate_approval(self, decision)


ApprovalDecision = Union[
    bool,
    Iterable["MigrationObject"],
    Iterable[tuple[Any, ...]],
    None,
]

AutogenerateApprovalFn = Callable[
    ["MigrationContext", "_GetRevArg", MigrationObjectManifest],
    ApprovalDecision,
]
"""Signature of the ``autogenerate_approval`` hook.

The callable receives the :class:`.MigrationContext`, the revision
identifiers that were passed to the environment, and the final
:class:`.MigrationObjectManifest`.

It may return:

* ``True`` to approve the complete manifest.
* ``False`` or ``None`` to reject it.
* an iterable of :class:`.MigrationObject` instances (or their
  :attr:`.MigrationObject.key` tuples) to approve only those objects.
  Any manifest object not named in the iterable causes the run to be
  rejected.

"""


def _constraint_location(
    op: MigrateOperation,
) -> tuple[str | None, str | None]:
    if isinstance(op, ops.CreateForeignKeyOp):
        return op.kw.get("source_schema"), op.source_table
    else:
        return getattr(op, "schema", None), getattr(op, "table_name", None)


def _object_for_op(op: MigrateOperation) -> MigrationObject | None:
    if isinstance(op, ops.RenameTableOp):
        return MigrationObject(
            type="table",
            action="rename",
            schema=op.schema,
            table_name=op.table_name,
            name=op.table_name,
            new_name=op.new_table_name,
            op_type=type(op).__name__,
        )
    elif isinstance(op, ops.CreateTableOp):
        return MigrationObject(
            type="table",
            action="create",
            schema=op.schema,
            table_name=op.table_name,
            name=op.table_name,
            op_type=type(op).__name__,
        )
    elif isinstance(op, ops.DropTableOp):
        return MigrationObject(
            type="table",
            action="drop",
            schema=op.schema,
            table_name=op.table_name,
            name=op.table_name,
            op_type=type(op).__name__,
        )
    elif isinstance(op, ops.AddColumnOp):
        return MigrationObject(
            type="column",
            action="create",
            schema=op.schema,
            table_name=op.table_name,
            name=op.column.name,
            op_type=type(op).__name__,
        )
    elif isinstance(op, ops.DropColumnOp):
        return MigrationObject(
            type="column",
            action="drop",
            schema=op.schema,
            table_name=op.table_name,
            name=op.column_name,
            op_type=type(op).__name__,
        )
    elif isinstance(op, ops.AlterColumnOp):
        action = "rename" if op.modify_name is not None else "alter"
        return MigrationObject(
            type="column",
            action=action,
            schema=op.schema,
            table_name=op.table_name,
            name=op.column_name,
            new_name=op.modify_name,
            op_type=type(op).__name__,
        )
    elif isinstance(op, ops.CreateIndexOp):
        return MigrationObject(
            type="index",
            action="create",
            schema=op.schema,
            table_name=op.table_name,
            name=str(op.index_name) if op.index_name is not None else None,
            op_type=type(op).__name__,
        )
    elif isinstance(op, ops.DropIndexOp):
        table_name = op.table_name
        if table_name is None:
            try:
                index = op.to_index()
            except Exception:
                index = None
            if index is not None and index.table is not None:
                table_name = index.table.name
        return MigrationObject(
            type="index",
            action="drop",
            schema=op.schema,
            table_name=table_name,
            name=str(op.index_name) if op.index_name is not None else None,
            op_type=type(op).__name__,
        )
    elif isinstance(op, ops.AddConstraintOp):
        schema, table_name = _constraint_location(op)
        return MigrationObject(
            type="constraint",
            action="create",
            schema=schema,
            table_name=table_name,
            name=(
                str(op.constraint_name)
                if op.constraint_name is not None
                else None
            ),
            constraint_type=op.constraint_type,
            op_type=type(op).__name__,
        )
    elif isinstance(op, ops.DropConstraintOp):
        return MigrationObject(
            type="constraint",
            action="drop",
            schema=op.schema,
            table_name=op.table_name,
            name=(
                str(op.constraint_name)
                if op.constraint_name is not None
                else None
            ),
            constraint_type=op.constraint_type,
            op_type=type(op).__name__,
        )
    elif isinstance(op, ops.CreateTableCommentOp):
        return MigrationObject(
            type="table_comment",
            action="create",
            schema=op.schema,
            table_name=op.table_name,
            op_type=type(op).__name__,
        )
    elif isinstance(op, ops.DropTableCommentOp):
        return MigrationObject(
            type="table_comment",
            action="drop",
            schema=op.schema,
            table_name=op.table_name,
            op_type=type(op).__name__,
        )
    elif isinstance(op, ops.BulkInsertOp):
        return MigrationObject(
            type="data",
            action="insert",
            schema=getattr(op.table, "schema", None),
            table_name=getattr(op.table, "name", None),
            op_type=type(op).__name__,
        )
    elif isinstance(op, ops.ExecuteSQLOp):
        return MigrationObject(
            type="sql",
            action="execute",
            op_type=type(op).__name__,
        )
    elif isinstance(op, ops.OpContainer):
        return None
    else:
        return MigrationObject(
            type="operation",
            action="execute",
            op_type=type(op).__name__,
        )


def _iter_objects(container: ops.OpContainer) -> Iterator[MigrationObject]:
    for op in container.ops:
        if isinstance(op, ops.OpContainer):
            yield from _iter_objects(op)
        else:
            obj = _object_for_op(op)
            if obj is not None:
                yield obj


def produce_approval_manifest(
    migration_scripts: Sequence[MigrationScript],
) -> MigrationObjectManifest:
    """Produce a :class:`.MigrationObjectManifest` for final directives.

    The given :class:`.MigrationScript` objects are expected to be the
    final structures that will be rendered, after all
    ``process_revision_directives`` hooks have run.  Only the upgrade
    operations are considered; these are the objects that the migration
    will modify when it is applied.

    :param migration_scripts: sequence of :class:`.MigrationScript`
     directives.

    """

    objects: list[MigrationObject] = []
    for script in migration_scripts:
        for upgrade_ops in script.upgrade_ops_list:
            objects.extend(_iter_objects(upgrade_ops))
    return MigrationObjectManifest(
        objects=tuple(objects), scripts=tuple(migration_scripts)
    )


def _normalize_approved(
    decision: ApprovalDecision,
) -> set[tuple[Any, ...]] | None:
    if decision is True:
        return None
    if decision is False or decision is None:
        return set()
    if isinstance(decision, (str, bytes)) or not isinstance(
        decision, Iterable
    ):
        raise TypeError(
            "autogenerate_approval hook must return True, False, None, "
            "or a collection of MigrationObject instances / key tuples; "
            f"got {decision!r}"
        )

    approved: set[tuple[Any, ...]] = set()
    for item in decision:
        if isinstance(item, MigrationObject):
            approved.add(item.key)
        elif isinstance(item, tuple):
            approved.add(item)
        else:
            raise TypeError(
                "autogenerate_approval hook returned an unsupported "
                f"approval item: {item!r}"
            )
    return approved


def evaluate_approval(
    manifest: MigrationObjectManifest, decision: ApprovalDecision
) -> tuple[MigrationObject, ...]:
    """Return the objects rejected by an approval decision.

    An empty tuple means the manifest is approved.  This helper is used
    internally by :class:`.RevisionContext` and may also be useful for
    testing an approval policy directly.

    """

    approved = _normalize_approved(decision)
    if approved is None:
        return ()
    return tuple(obj for obj in manifest.objects if obj.key not in approved)


__all__ = [
    "ApprovalDecision",
    "AutogenerateApprovalFn",
    "MigrationObject",
    "MigrationObjectManifest",
    "evaluate_approval",
    "produce_approval_manifest",
]
