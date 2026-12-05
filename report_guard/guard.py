"""Execution-point field authorization for deferred Tortoise QuerySets.

The reporting layer treats a :class:`tortoise.queryset.QuerySet` as a deferred
executable: the report is previewed long before the worker submits it, clones
it to add relations (``prefetch_related`` / ``select_related``) and annotations,
and queues the derived object.  Field permissions can change in that window.

This module is the security boundary that the worker must cross instead of
``await queryset`` directly:

* :class:`FieldPolicy` is the live, versioned column-allow list.  Revoking a
  column mutates the policy; already-issued :class:`Permit` snapshots stay
  frozen.
* :meth:`FieldGuard.resolve_usage` computes the **final** physical column set
  of a QuerySet at the execution point: the ``.only()`` projection, every
  column reached by annotation terms/joins (observed in the built pypika
  statement), ``select_related`` paths and every delayed
  ``prefetch_related`` target (including nested prefetches and custom
  ``Prefetch`` querysets).
* :meth:`FieldGuard.execute` evaluates that final set against the live policy
  before the first SQL statement is sent.  A permitted run receives a frozen
  :class:`Permit` in a :mod:`contextvars` variable; Tortoise's internal
  prefetch QuerySets execute inside the same context and are checked against
  the frozen snapshot, so a revocation made while the read is in flight does
  not rewrite the agreement of the started read.
* :meth:`FieldGuard.install_chokepoint` additionally wraps
  :meth:`QuerySet._execute` so that *every* QuerySet execution -- including
  the clones Tortoise builds internally for prefetch -- passes the same check
  at the true dispatch point.  Denials raise :class:`FieldAccessDenied` before
  the database client is touched, hence no statement reaches SQLite.
"""

from __future__ import annotations

import contextvars
import itertools
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from pypika_tortoise import Table
from pypika_tortoise.terms import Field as PypikaField

from tortoise.models import Model
from tortoise.queryset import QuerySet

if TYPE_CHECKING:  # pragma: no cover
    from .recorder import StatementRecorder

#: Label of the job currently executing on this task/context.  The statement
#: recorder reads it to attribute every SQL statement (including prefetch
#: statements spawned via ``asyncio.gather``) to the queued report job.
active_label: contextvars.ContextVar[str] = contextvars.ContextVar(
    "report_guard_active_label", default=""
)

#: Frozen permission snapshot for the QuerySet execution running in this
#: context.  ``None`` means no guarded outer run (checks use the live policy).
active_permit: contextvars.ContextVar[Permit | None] = contextvars.ContextVar(
    "report_guard_active_permit", default=None
)


@dataclass(frozen=True)
class ColumnRef:
    """A physical SQLite table column, the currency of field permission."""

    table: str
    column: str

    def __str__(self) -> str:
        return f"{self.table}.{self.column}"


class FieldAccessDenied(PermissionError):
    """Raised when the final field set of a QuerySet is not permitted."""

    def __init__(
        self,
        denied: list[ColumnRef] | set[ColumnRef],
        *,
        policy_version: int,
        scope: str = "policy",
        label: str = "",
    ) -> None:
        self.denied = sorted(denied, key=lambda ref: (ref.table, ref.column))
        self.policy_version = policy_version
        self.scope = scope
        self.label = label
        rendered = ", ".join(str(ref) for ref in self.denied) or "<none>"
        super().__init__(
            f"Field access denied for report job {label!r} ({scope} v{policy_version}): "
            f"unpermitted column(s) [{rendered}]"
        )


@dataclass
class FieldPolicy:
    """Live, versioned allow-list of physical columns.

    The policy starts explicit; call :meth:`allow_model` for the columns a
    report role may read.  :meth:`revoke_model_field` removes one column and
    bumps :attr:`version`.  Permits capture ``frozenset`` snapshots, so a
    revocation never affects runs that already hold a permit.
    """

    _allowed: set[ColumnRef] = field(default_factory=set)
    version: int = 0

    def allow(self, ref: ColumnRef) -> None:
        self._allowed.add(ref)
        self.version += 1

    def allow_model(self, model: type[Model]) -> set[ColumnRef]:
        refs = {ColumnRef(model._meta.db_table, column) for column in model._meta.db_fields}
        self._allowed.update(refs)
        self.version += 1
        return refs

    def allow_model_fields(self, model: type[Model], field_names: list[str]) -> set[ColumnRef]:
        refs = set()
        for name in field_names:
            db_column = model._meta.fields_db_projection[name]
            refs.add(ColumnRef(model._meta.db_table, db_column))
        self._allowed.update(refs)
        self.version += 1
        return refs

    def revoke(self, ref: ColumnRef) -> bool:
        existed = ref in self._allowed
        self._allowed.discard(ref)
        self.version += 1
        return existed

    def revoke_model_field(self, model: type[Model], field_name: str) -> ColumnRef:
        db_column = model._meta.fields_db_projection[field_name]
        ref = ColumnRef(model._meta.db_table, db_column)
        self.revoke(ref)
        return ref

    def allows(self, ref: ColumnRef) -> bool:
        return ref in self._allowed

    def snapshot(self) -> frozenset[ColumnRef]:
        return frozenset(self._allowed)


@dataclass(frozen=True)
class Permit:
    """Immutable authorization agreement for one started QuerySet run."""

    permit_id: int
    policy_version: int
    granted: frozenset[ColumnRef]
    label: str


@dataclass
class QueryUsage:
    """Resolved final field usage of one QuerySet."""

    refs: set[ColumnRef]
    sql_refs: set[ColumnRef]
    raw_sql_columns: set[tuple[str | None, str]]
    unmapped_columns: list[tuple[str | None, str]]
    sql: str


@dataclass(frozen=True)
class PreviewSnapshot:
    """Evidence produced by previewing a deferred QuerySet (no SQL sent)."""

    label: str
    sql: str
    refs: frozenset[ColumnRef]
    sql_columns: frozenset[tuple[str | None, str]]
    policy_version: int


def _walk_pypika_nodes(node: Any, out: set[tuple[str | None, str]], seen: set[int]) -> None:
    """Collect ``(table_qualifier, column)`` pairs from a pypika expression tree.

    Only pypika-owned nodes are traversed (plus containers), so arbitrary
    Python objects attached to a query builder can never leak the walk into
    imported modules.
    """

    if node is None:
        return
    if isinstance(node, PypikaField):
        table = getattr(node, "table", None)
        qualifier = table.get_table_name() if isinstance(table, Table) else None
        out.add((qualifier, node.name))
        return
    if isinstance(node, Table):
        return
    if isinstance(node, list | tuple | set | frozenset):
        for item in node:
            _walk_pypika_nodes(item, out, seen)
        return
    node_type = type(node)
    if not str(getattr(node_type, "__module__", "")).startswith("pypika_tortoise"):
        return
    node_id = id(node)
    if node_id in seen:
        return
    seen.add(node_id)
    for value in vars(node).values():
        _walk_pypika_nodes(value, out, seen)


def collect_query_columns(query: Any) -> set[tuple[str | None, str]]:
    """Return every physical column referenced anywhere in a built pypika Query."""

    columns: set[tuple[str | None, str]] = set()
    seen: set[int] = set()
    for slot in ("_selects", "_wheres", "_orderbys", "_groupbys", "_havings", "_joins"):
        _walk_pypika_nodes(getattr(query, slot, None), columns, seen)
    return columns


class FieldGuard:
    """Evaluates QuerySet field usage against a :class:`FieldPolicy`."""

    def __init__(self, policy: FieldPolicy, recorder: StatementRecorder | None = None) -> None:
        self.policy = policy
        self.recorder = recorder
        self._models: dict[str, type[Model]] = {}
        self._table_columns: dict[str, set[str]] = {}
        self._permit_seq = itertools.count(1)
        self._chokepoint_installed = False
        self._original_execute: Any = None

    def register_models(self, *models: type[Model]) -> FieldGuard:
        for model in models:
            table = model._meta.db_table
            self._models[table] = model
            self._table_columns[table] = set(model._meta.db_fields)
        return self

    # ------------------------------------------------------------------ #
    # Field-set resolution
    # ------------------------------------------------------------------ #

    @staticmethod
    def _refs_for_lookup(root_model: type[Model], lookup: str) -> set[ColumnRef]:
        """Resolve a ``a__b__column`` lookup to physical ``(table, column)`` refs."""

        parts = lookup.split("__")
        model = root_model
        refs: set[ColumnRef] = set()
        for index, part in enumerate(parts):
            field_object = model._meta.fields_map[part]
            if index < len(parts) - 1:
                model = field_object.related_model  # type: ignore[attr-defined]
            else:
                db_column = model._meta.fields_db_projection[part]
                refs.add(ColumnRef(model._meta.db_table, db_column))
        return refs

    def _refs_from_selection(self, qs: QuerySet) -> set[ColumnRef]:
        refs: set[ColumnRef] = set()
        if qs._fields_for_select:
            for expression in qs._fields_for_select:
                refs.update(self._refs_for_lookup(qs.model, expression))
        else:
            refs.update(
                ColumnRef(qs.model._meta.db_table, column) for column in qs.model._meta.db_fields
            )
        return refs

    def _refs_from_prefetch(self, qs: QuerySet, _visited: set[int] | None = None) -> set[ColumnRef]:
        visited = _visited if _visited is not None else set()
        if id(qs) in visited:
            return set()
        visited.add(id(qs))
        refs: set[ColumnRef] = set()

        for relation_name, forwarded in qs._prefetch_map.items():
            relation = qs.model._meta.fields_map[relation_name]
            related_model: type[Model] = relation.related_model  # type: ignore[attr-defined]
            # The default prefetch query is ``related_model.all()``: every
            # physical column of the related table is selected.
            refs.update(
                ColumnRef(related_model._meta.db_table, column)
                for column in related_model._meta.db_fields
            )
            for forwarded_lookup in forwarded:
                if isinstance(forwarded_lookup, str) and forwarded_lookup:
                    refs.update(self._refs_for_lookup(related_model, forwarded_lookup))
                else:  # a nested Prefetch object
                    nested_queryset = getattr(forwarded_lookup, "queryset", None)
                    if nested_queryset is not None:
                        refs.update(self._refs_from_prefetch(nested_queryset, visited))

        for related_queries in qs._prefetch_queries.values():
            for _to_attr, related_queryset in related_queries:
                refs.update(self.resolve_usage(related_queryset, _visited=visited).refs)
        return refs

    def _refs_from_select_related(self, qs: QuerySet) -> set[ColumnRef]:
        refs: set[ColumnRef] = set()
        for relation_path in qs._select_related:
            parts = relation_path.split("__")
            model = qs.model
            for part in parts:
                relation = model._meta.fields_map[part]
                model = relation.related_model  # type: ignore[attr-defined]
                # ``_join_select_related`` projects all related db fields when no
                # ``.only()`` subset is in play.
                if not qs._fields_for_select:
                    refs.update(
                        ColumnRef(model._meta.db_table, column) for column in model._meta.db_fields
                    )
        return refs

    def _map_sql_columns(
        self, raw_columns: set[tuple[str | None, str]], query: Any
    ) -> tuple[set[ColumnRef], list[tuple[str | None, str]]]:
        alias_to_table: dict[str, str] = {}
        for join in getattr(query, "_joins", []) or []:
            joined_table = getattr(join, "table", None)
            if isinstance(joined_table, Table):
                base_name = joined_table._table_name
                qualifier = joined_table.get_table_name()
                alias_to_table[base_name] = base_name
                if qualifier:
                    alias_to_table[qualifier] = base_name

        refs: set[ColumnRef] = set()
        unmapped: list[tuple[str | None, str]] = []
        for qualifier, column in raw_columns:
            table_name = qualifier
            if qualifier is not None and qualifier in alias_to_table:
                table_name = alias_to_table[qualifier]
            if table_name in self._table_columns and column in self._table_columns[table_name]:
                refs.add(ColumnRef(table_name, column))
            else:
                unmapped.append((qualifier, column))
        return refs, unmapped

    def resolve_usage(self, qs: QuerySet, _visited: set[int] | None = None) -> QueryUsage:
        """Build the final query shape and resolve every physical column used."""

        qs._make_query()
        sql = qs.query.get_parameterized_sql()[0]

        spec_refs = self._refs_from_selection(qs)
        spec_refs.update(self._refs_from_select_related(qs))
        spec_refs.update(self._refs_from_prefetch(qs, _visited))

        raw_sql_columns = collect_query_columns(qs.query)
        sql_refs, unmapped = self._map_sql_columns(raw_sql_columns, qs.query)

        return QueryUsage(
            refs=spec_refs | sql_refs,
            sql_refs=sql_refs,
            raw_sql_columns=raw_sql_columns,
            unmapped_columns=unmapped,
            sql=sql,
        )

    def preview(self, qs: QuerySet, label: str = "preview") -> PreviewSnapshot:
        """Render SQL and resolve fields without sending anything to the DB."""

        sql = qs.sql()
        usage = self.resolve_usage(qs)
        return PreviewSnapshot(
            label=label,
            sql=sql,
            refs=frozenset(usage.refs),
            sql_columns=frozenset(usage.raw_sql_columns),
            policy_version=self.policy.version,
        )

    # ------------------------------------------------------------------ #
    # Authorization decisions
    # ------------------------------------------------------------------ #

    def check(
        self,
        refs: set[ColumnRef] | frozenset[ColumnRef],
        *,
        permit: Permit | None = None,
        label: str = "",
    ) -> None:
        if permit is not None:
            denied = [ref for ref in refs if ref not in permit.granted]
            if denied:
                raise FieldAccessDenied(
                    denied,
                    policy_version=permit.policy_version,
                    scope="frozen-permit",
                    label=label or permit.label,
                )
            return
        allowed = self.policy.snapshot()
        denied = [ref for ref in refs if ref not in allowed]
        if denied:
            raise FieldAccessDenied(
                denied, policy_version=self.policy.version, scope="live-policy", label=label
            )

    def begin_permit(self, label: str, refs: set[ColumnRef]) -> Permit:
        """Check the live policy and freeze the resulting agreement."""

        self.check(refs, label=label)
        return Permit(
            permit_id=next(self._permit_seq),
            policy_version=self.policy.version,
            granted=self.policy.snapshot(),
            label=label,
        )

    async def execute(self, qs: QuerySet, label: str = "") -> Any:
        """The worker's guarded execution entry point.

        Evaluates the final field set against the current policy, freezes a
        permit for the whole QuerySet execution (including Tortoise's internal
        prefetch queries) and only then awaits the QuerySet.
        """

        label_token = active_label.set(label)
        existing_permit = active_permit.get()
        try:
            if existing_permit is not None:
                # Nested QuerySet execution spawned by an already-guarded run.
                usage = self.resolve_usage(qs)
                self.check(usage.refs, permit=existing_permit, label=label)
                return await qs

            usage = self.resolve_usage(qs)
            permit = self.begin_permit(label, usage.refs)
            permit_token = active_permit.set(permit)
            try:
                return await qs
            finally:
                active_permit.reset(permit_token)
        finally:
            active_label.reset(label_token)

    # ------------------------------------------------------------------ #
    # True execution chokepoint: wrap QuerySet._execute
    # ------------------------------------------------------------------ #

    def install_chokepoint(self) -> None:
        if self._chokepoint_installed:
            return
        original_execute = QuerySet._execute
        guard = self

        async def guarded_execute(self_queryset: QuerySet) -> Any:
            permit = active_permit.get()
            usage = guard.resolve_usage(self_queryset)
            if permit is None:
                guard.check(usage.refs, label=active_label.get())
            else:
                guard.check(usage.refs, permit=permit, label=active_label.get())
            return await original_execute(self_queryset)

        QuerySet._execute = guarded_execute  # type: ignore[method-assign]
        self._original_execute = original_execute
        self._chokepoint_installed = True

    def remove_chokepoint(self) -> None:
        if not self._chokepoint_installed:
            return
        QuerySet._execute = self._original_execute  # type: ignore[method-assign]
        self._chokepoint_installed = False
