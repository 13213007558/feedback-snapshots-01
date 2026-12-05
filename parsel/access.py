"""Explicit, shared purpose-scoped field access for Parsel extraction flows.

A support team is only allowed to read the fields that a shared
:class:`FieldContract` releases for their *purpose*.  Collected records exist
in two representations at the same time:

* the outer entry -- the HTML page (:meth:`PurposeScope.html`), queried with
  CSS/XPath;
* the inner entry -- the JSON embedded in that page
  (:meth:`PurposeScope.json`), queried with JMESPath.

The same canonical field name can sit at different levels in the two
representations (for example the customer ``name`` in
``.customer .name`` versus ``customer.contact.name``), so every
:class:`FieldBinding` carries the format-specific query that reaches it.

One :class:`PurposeScope` -- a contract bound to a purpose -- is the explicit
sharing handle.  It is used by both entries and is propagated, by reference,
through every child :class:`~parsel.Selector` that Parsel builds while
filtering, expanding lists and chaining sub-queries (see
``Selector.access_scope``).  The support-facing :class:`RecordProjection`
contains only released fields and holds the real extracted Python values, so
continued filtering, ``SelectorList.getall()``/``flatten`` and
``json.dumps`` keep returning the genuine results.  A separate internal
:class:`Reconciliation` ledger records, for every declared field and format,
whether the source actually held a value and what the access decision was: a
field withheld by policy is reported as ``denied`` with its source evidence,
never as ``missing``.  The underlying Parsel selectors stay reachable via
:attr:`ScopedRecord.selector` and remain fully usable for internal
extraction.

Basic usage::

    contract = FieldContract([
        FieldBinding("ticket_id", purposes={"support"},
                     css=".ticket-id::text", jmespath="ticket.id"),
        FieldBinding("customer_name", purposes={"support"},
                     css=".customer .name::text",
                     jmespath="customer.contact.name"),
        FieldBinding("staff_name", purposes={"internal"},
                     css=".owner .name::text", jmespath="audit.owner.name"),
    ])
    scope = contract.for_purpose("support")

    page = scope.html(html_text)          # outer entry (web page)
    page_records = page.records("main.record")   # initial query
    projection = page_records[0].extract()       # sub-queries + projection
    assert projection["ticket_id"] == "T-1"
    assert "staff_name" not in projection        # denied for "support"

    embedded = scope.json(embedded_json)         # inner entry (embedded JSON)
    json_records = embedded.records("record")   # initial JMESPath query
    ledger = json_records[0].reconcile()         # source-vs-output reconciliation
    staff = ledger.get("staff_name")
    assert staff.decision is AccessDecision.DENIED and staff.source_present

The two-record cross-format acceptance scenario is encoded in
``tests/test_field_access.py`` and runnable as
``examples/field_access_reconcile.py``.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

from .selector import Selector, SelectorList

__all__ = [
    "AccessDecision",
    "FieldBinding",
    "FieldContract",
    "PurposeScope",
    "FormatEntry",
    "ScopedRecord",
    "ScopedRecordSet",
    "RecordProjection",
    "FieldView",
    "ReconciledField",
    "Reconciliation",
]


class AccessDecision(str, Enum):
    """Access decision for one canonical field in one representation."""

    VISIBLE = "visible"
    """Released for the purpose and a real value was extracted."""

    DENIED = "denied"
    """Declared in the contract but not released for this purpose.

    The source may still contain the value; the reconciliation ledger keeps
    that source evidence so a withheld field is never mistaken for a missing
    one.
    """

    MISSING = "missing"
    """Released for the purpose, but the bound query matched no source value."""


@dataclass(frozen=True)
class FieldBinding:
    """One canonical field with its purpose grants and per-format paths.

    ``name`` is the shared canonical name used across the HTML and JSON
    entries.  ``purposes`` lists the purposes (for example ``"support"``)
    that may read the field.  Exactly one format query is used per entry:
    ``css`` (or ``xpath``) for the outer HTML entry and ``jmespath`` for the
    inner JSON entry.  Set ``multiple=True`` to expand every match with
    :meth:`SelectorList.getall`.  Set ``children`` to project each matched
    item (a list of records) through another :class:`FieldContract`.
    """

    name: str
    purposes: frozenset[str] = frozenset()
    css: str | None = None
    xpath: str | None = None
    jmespath: str | None = None
    multiple: bool = False
    children: FieldContract | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("FieldBinding.name must be a non-empty string")
        object.__setattr__(self, "purposes", frozenset(self.purposes))
        if self.css is not None and self.xpath is not None:
            raise ValueError(
                f"FieldBinding {self.name!r} cannot define both css and xpath"
            )
        if self.children is None and not (self.css or self.xpath or self.jmespath):
            raise ValueError(
                f"FieldBinding {self.name!r} needs a css/xpath/jmespath query "
                "or a children contract"
            )

    def query_for(self, format_: str) -> str:
        """Return the query expression used for ``"html"`` or ``"json"``."""
        if format_ == "html":
            return self.xpath if self.xpath is not None else (self.css or "")
        if self.jmespath is not None:
            return self.jmespath
        return ""


class FieldContract:
    """Explicit shared declaration of canonical fields and their grants.

    A contract is the single source of truth that both the HTML (outer) and
    JSON (inner) extraction entries share.  Create a purpose-scoped view with
    :meth:`for_purpose`; the resulting :class:`PurposeScope` is the object
    passed to both entries and propagated through Parsel child selectors.
    """

    def __init__(
        self,
        fields: Sequence[FieldBinding] | Iterable[FieldBinding],
        *,
        name: str = "field-contract",
    ) -> None:
        self.name = name
        self._bindings: dict[str, FieldBinding] = {}
        for binding in fields:
            if not isinstance(binding, FieldBinding):
                raise TypeError(
                    "FieldContract fields must be FieldBinding instances, got "
                    f"{binding.__class__.__name__}"
                )
            if binding.name in self._bindings:
                raise ValueError(f"Duplicate FieldBinding name: {binding.name!r}")
            self._bindings[binding.name] = binding

    def __iter__(self):
        return iter(self._bindings.values())

    def __len__(self) -> int:
        return len(self._bindings)

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(self._bindings)

    def get(self, name: str) -> FieldBinding | None:
        return self._bindings.get(name)

    def binding(self, name: str) -> FieldBinding:
        binding = self._bindings.get(name)
        if binding is None:
            raise KeyError(
                f"Undeclared field {name!r}; declare it as a FieldBinding "
                "in the shared FieldContract"
            )
        return binding

    def for_purpose(self, purpose: str) -> PurposeScope:
        if not isinstance(purpose, str) or not purpose.strip():
            raise ValueError("purpose must be a non-empty string")
        return PurposeScope(self, purpose)


class PurposeScope:
    """A :class:`FieldContract` bound to one access purpose.

    This is the explicit sharing handle: construct one scope and hand the same
    instance to :meth:`html` and :meth:`json` (and to every nested record
    flow).  The scope reference is also attached to the root Parsel selector
    and inherited, by identity, by child selectors built through chained
    queries.
    """

    def __init__(self, contract: FieldContract, purpose: str) -> None:
        self.contract = contract
        self.purpose = purpose

    def allows(self, name: str) -> bool:
        binding = self.contract.get(name)
        return binding is not None and self.purpose in binding.purposes

    def tag(self, selector: Selector) -> Selector:
        """Attach this shared scope to a Parsel selector (and its children)."""
        selector._access_scope = self
        return selector

    def bind(
        self,
        selector: Selector,
        *,
        format_: str | None = None,
        record_id: str | None = None,
    ) -> ScopedRecord:
        """Bind this shared scope to an existing Parsel selector.

        Use this when the record root is already a :class:`~parsel.Selector`
        (for example one produced by an initial query or by the internal
        extraction flow).  ``format_`` is inferred from ``selector.type``;
        XML and text selectors use the HTML/CSS-XPath query path.
        """
        if format_ is None:
            format_ = selector.type
        if format_ in ("html", "xml", "text"):
            entry_format = "html"
        elif format_ == "json":
            entry_format = "json"
        else:
            raise ValueError(f"Cannot bind a selector of type {format_!r}")
        return ScopedRecord(
            selector=selector,
            scope=self,
            format_=entry_format,
            record_id=record_id,
        )

    def html(
        self,
        source: str | bytes | bytearray | Selector,
        *,
        encoding: str = "utf-8",
        base_url: str | None = None,
    ) -> FormatEntry:
        """Open the outer entry: an HTML page (or HTML Selector)."""
        return FormatEntry.from_html(source, self, encoding=encoding, base_url=base_url)

    def json(
        self,
        source: str | bytes | bytearray | dict[str, Any] | list[Any] | Selector,
    ) -> FormatEntry:
        """Open the inner entry: JSON embedded in the page (or a JSON Selector)."""
        return FormatEntry.from_json(source, self)

    # Descriptive aliases for the two entry points.
    html_entry = html
    json_entry = json


class FormatEntry:
    """One representation entry (``"html"`` outer or ``"json"`` inner)."""

    def __init__(self, *, scope: PurposeScope, format_: str, root: Selector) -> None:
        self.scope = scope
        self.format = format_
        self.root = root
        scope.tag(root)

    @classmethod
    def from_html(
        cls,
        source: str | bytes | bytearray | Selector,
        scope: PurposeScope,
        *,
        encoding: str = "utf-8",
        base_url: str | None = None,
    ) -> FormatEntry:
        if isinstance(source, Selector):
            root = source
        elif isinstance(source, (bytes, bytearray)):
            root = Selector(
                body=bytes(source),
                type="html",
                encoding=encoding,
                base_url=base_url,
            )
        elif isinstance(source, str):
            root = Selector(text=source, type="html", base_url=base_url)
        else:
            raise TypeError(
                "HTML entry expects str, bytes, bytearray or Selector, got "
                f"{source.__class__.__name__}"
            )
        return cls(scope=scope, format_="html", root=root)

    @classmethod
    def from_json(
        cls,
        source: str | bytes | bytearray | dict[str, Any] | list[Any] | Selector,
        scope: PurposeScope,
    ) -> FormatEntry:
        if isinstance(source, Selector):
            root = source
        elif isinstance(source, (dict, list)):
            root = Selector(root=source, type="json")
        elif isinstance(source, (bytes, bytearray)):
            root = Selector(body=bytes(source), type="json")
        elif isinstance(source, str):
            root = Selector(text=source, type="json")
        else:
            raise TypeError(
                "JSON entry expects str, bytes, bytearray, dict, list or "
                f"Selector, got {source.__class__.__name__}"
            )
        return cls(scope=scope, format_="json", root=root)

    def records(self, query: str, *, via: str | None = None) -> ScopedRecordSet:
        """Run the initial query and return one :class:`ScopedRecord` per match.

        For the HTML entry the default *via* is ``"css"`` (``"xpath"`` is
        also accepted).  For the JSON entry the default is ``"jmespath"``
        (``"jsonpath"`` requires an installed JSONPath backend).
        """
        if self.format == "html":
            kind = via or "css"
            if kind == "css":
                matched = self.root.css(query)
            elif kind == "xpath":
                matched = self.root.xpath(query)
            else:
                raise ValueError(
                    f"Unsupported initial query kind {kind!r} for the HTML entry"
                )
        else:
            kind = via or "jmespath"
            if kind == "jmespath":
                matched = self.root.jmespath(query)
            elif kind == "jsonpath":
                matched = self.root.jsonpath(query)
            else:
                raise ValueError(
                    f"Unsupported initial query kind {kind!r} for the JSON entry"
                )
        records = [
            ScopedRecord(selector=item, scope=self.scope, format_=self.format)
            for item in matched
        ]
        return ScopedRecordSet(records)


class ScopedRecordSet(list["ScopedRecord"]):
    """List of records from an initial query, with batch extraction helpers."""

    def extract(self, names: Sequence[str] | None = None) -> list[RecordProjection]:
        return [record.extract(names) for record in self]

    def reconcile(self, names: Sequence[str] | None = None) -> list[Reconciliation]:
        return [record.reconcile(names) for record in self]


@dataclass(frozen=True)
class FieldView:
    """Support-facing view of one field.

    ``value`` is the real extracted value only when ``decision`` is
    :data:`AccessDecision.VISIBLE`; it is ``None`` for denied and missing
    fields so the support channel can never observe a withheld value.
    """

    name: str
    decision: AccessDecision
    value: Any
    query: str
    format: str

    def __bool__(self) -> bool:
        return self.decision is AccessDecision.VISIBLE


@dataclass(frozen=True)
class ReconciledField:
    """One row of the internal source-vs-output reconciliation ledger."""

    name: str
    format: str
    query: str
    decision: AccessDecision
    source_present: bool
    source_value: Any
    output_value: Any
    depth: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "field": self.name,
            "format": self.format,
            "query": self.query,
            "decision": self.decision.value,
            "source_present": self.source_present,
            "source_value": self.source_value,
            "output_value": self.output_value,
        }


class Reconciliation:
    """Ledger of every contract field for one record in one representation."""

    def __init__(
        self,
        rows: Sequence[ReconciledField],
        *,
        scope: PurposeScope,
        format_: str,
        record_id: str | None = None,
    ) -> None:
        self.rows: tuple[ReconciledField, ...] = tuple(rows)
        self.scope = scope
        self.format = format_
        self.record_id = record_id

    def get(self, name: str) -> ReconciledField | None:
        for row in self.rows:
            if row.name == name:
                return row
        return None

    def require(self, name: str) -> ReconciledField:
        row = self.get(name)
        if row is None:
            raise KeyError(f"Field {name!r} is not part of this reconciliation")
        return row

    def top_level(self) -> tuple[ReconciledField, ...]:
        return tuple(row for row in self.rows if row.depth == 0)

    def by_decision(self, decision: AccessDecision) -> tuple[ReconciledField, ...]:
        return tuple(row for row in self.rows if row.decision is decision)

    def audit_table(self) -> list[dict[str, Any]]:
        """JSON-safe rows for printing or storing the reconciliation report."""
        return [row.to_dict() for row in self.rows]

    def denied_source_values(self) -> dict[str, Any]:
        """Map denied field names to the real source values (internal audit)."""
        return {
            row.name: row.source_value
            for row in self.rows
            if row.decision is AccessDecision.DENIED and row.source_present
        }


class RecordProjection(dict[str, Any]):
    """The support-team payload for one record: only released canonical fields.

    It is a plain ``dict`` of the real extracted values (strings, lists and
    nested projections), so it survives continued filtering results,
    ``getall``/``flatten`` expansion and :func:`json.dumps` unchanged.
    Allowed fields that are absent from the source are present with ``None``
    and a :class:`FieldView` with :data:`AccessDecision.MISSING`; denied fields
    are absent from the mapping entirely and are explained by the
    :class:`Reconciliation` ledger instead.
    """

    def __init__(
        self,
        data: dict[str, Any],
        *,
        views: Sequence[FieldView],
        scope: PurposeScope,
        format_: str,
        record_id: str | None = None,
    ) -> None:
        super().__init__(data)
        self.views: tuple[FieldView, ...] = tuple(views)
        self.scope = scope
        self.format = format_
        self.record_id = record_id

    def view(self, name: str) -> FieldView:
        for view in self.views:
            if view.name == name:
                return view
        raise KeyError(f"Field {name!r} has no view in this projection")

    def views_names(self) -> tuple[str, ...]:
        """Canonical names covered by this projection, including denied ones."""
        return tuple(view.name for view in self.views)

    def visible_views(self) -> tuple[FieldView, ...]:
        return tuple(view for view in self.views if view.decision is AccessDecision.VISIBLE)

    def missing_views(self) -> tuple[FieldView, ...]:
        return tuple(view for view in self.views if view.decision is AccessDecision.MISSING)

    def to_dict(self) -> dict[str, Any]:
        return dict(self)

    def to_json(self, *, ensure_ascii: bool = False, indent: int | str | None = None, **kwargs: Any) -> str:
        """Serialize the support payload with the standard library JSON encoder."""
        return json.dumps(self, ensure_ascii=ensure_ascii, indent=indent, **kwargs)


class ScopedRecord:
    """One record root selected by the initial query, bound to a shared scope.

    The wrapped Parsel selector is available as :attr:`selector` (alias
    :attr:`raw`); it remains a fully functional :class:`~parsel.Selector` for
    internal extraction.  Every child selector it builds inherits
    :attr:`scope` by reference.
    """

    def __init__(
        self,
        *,
        selector: Selector,
        scope: PurposeScope,
        format_: str,
        record_id: str | None = None,
    ) -> None:
        self._selector = selector
        self.scope = scope
        self.format = format_
        self.record_id = record_id
        scope.tag(selector)

    @property
    def selector(self) -> Selector:
        return self._selector

    @property
    def raw(self) -> Selector:
        return self._selector

    def query(self, kind: str, query: str) -> SelectorList[Selector]:
        """Run a continued Parsel sub-query; the shared scope propagates."""
        if kind == "css":
            return self._selector.css(query)
        if kind == "xpath":
            return self._selector.xpath(query)
        if kind == "jmespath":
            return self._selector.jmespath(query)
        if kind == "jsonpath":
            return self._selector.jsonpath(query)
        raise ValueError(f"Unsupported query kind {kind!r}")

    def field(self, name: str) -> FieldView:
        binding = self.scope.contract.binding(name)
        return _project_binding(binding, self._selector, self.format, self.scope)

    def extract(
        self,
        names: Sequence[str] | None = None,
        *,
        contract: FieldContract | None = None,
    ) -> RecordProjection:
        """Run the contract sub-queries and return the support-safe projection."""
        active_contract = contract or self.scope.contract
        return _project_contract(
            active_contract,
            self.scope.purpose,
            self._selector,
            self.format,
            names=names,
            record_id=self.record_id,
        )

    def reconcile(
        self,
        names: Sequence[str] | None = None,
        *,
        contract: FieldContract | None = None,
    ) -> Reconciliation:
        """Build the internal source-vs-output ledger for this record."""
        active_contract = contract or self.scope.contract
        scope = active_contract.for_purpose(self.scope.purpose)
        rows: list[ReconciledField] = []
        _collect_rows(
            active_contract,
            self.scope.purpose,
            self._selector,
            self.format,
            rows,
            prefix="",
            depth=0,
        )
        if names is not None:
            wanted = set(names)
            rows = [row for row in rows if row.name.split("[", 1)[0] in wanted]
        return Reconciliation(
            rows,
            scope=scope,
            format_=self.format,
            record_id=self.record_id,
        )


def _selected_bindings(
    contract: FieldContract, names: Sequence[str] | None
) -> tuple[FieldBinding, ...]:
    if names is None:
        return tuple(contract)
    return tuple(contract.binding(name) for name in names)


def _run_binding_query(
    binding: FieldBinding, selector: Selector, format_: str
) -> SelectorList[Selector]:
    if format_ == "html":
        if binding.xpath is not None:
            return selector.xpath(binding.xpath)
        return selector.css(binding.css or "")
    return selector.jmespath(binding.jmespath or "")


def _raw_scalar_value(binding: FieldBinding, matches: SelectorList[Selector]) -> tuple[bool, Any]:
    """Extract the real source value the same way the Parsel flow would."""
    if not matches:
        return False, None
    if binding.multiple:
        return True, matches.getall()
    return True, matches.get(default=None)


def _project_contract(
    contract: FieldContract,
    purpose: str,
    selector: Selector,
    format_: str,
    *,
    names: Sequence[str] | None = None,
    record_id: str | None = None,
) -> RecordProjection:
    scope = contract.for_purpose(purpose)
    data: dict[str, Any] = {}
    views: list[FieldView] = []
    for binding in _selected_bindings(contract, names):
        view = _project_binding(binding, selector, format_, scope)
        views.append(view)
        if purpose in binding.purposes:
            data[binding.name] = view.value
    return RecordProjection(
        data,
        views=views,
        scope=scope,
        format_=format_,
        record_id=record_id,
    )


def _project_binding(
    binding: FieldBinding,
    selector: Selector,
    format_: str,
    scope: PurposeScope,
) -> FieldView:
    query = binding.query_for(format_)
    allowed = scope.purpose in binding.purposes

    if binding.children is not None:
        matches = _run_binding_query(binding, selector, format_)
        if not matches:
            if allowed:
                return FieldView(
                    binding.name, AccessDecision.MISSING, None, query, format_
                )
            return FieldView(binding.name, AccessDecision.DENIED, None, query, format_)
        item_projections = [
            _project_contract(
                binding.children, scope.purpose, item, format_
            )
            for item in matches
        ]
        if not allowed:
            return FieldView(binding.name, AccessDecision.DENIED, None, query, format_)
        return FieldView(
            binding.name,
            AccessDecision.VISIBLE,
            [dict(projection) for projection in item_projections],
            query,
            format_,
        )

    matches = _run_binding_query(binding, selector, format_)
    present, raw_value = _raw_scalar_value(binding, matches)
    if not allowed:
        # The support channel never receives the withheld value.
        return FieldView(binding.name, AccessDecision.DENIED, None, query, format_)
    if not present:
        return FieldView(binding.name, AccessDecision.MISSING, None, query, format_)
    return FieldView(binding.name, AccessDecision.VISIBLE, raw_value, query, format_)


def _collect_rows(
    contract: FieldContract,
    purpose: str,
    selector: Selector,
    format_: str,
    rows: list[ReconciledField],
    *,
    prefix: str,
    depth: int,
) -> None:
    for binding in tuple(contract):
        name = f"{prefix}{binding.name}"
        query = binding.query_for(format_)
        allowed = purpose in binding.purposes
        matches = _run_binding_query(binding, selector, format_)

        if binding.children is not None:
            present = bool(matches)
            if allowed:
                projection = _project_binding(
                    binding, selector, format_, contract.for_purpose(purpose)
                )
                output_value = projection.value
                decision = AccessDecision.VISIBLE if present else AccessDecision.MISSING
            else:
                output_value = None
                decision = AccessDecision.DENIED
            rows.append(
                ReconciledField(
                    name=name,
                    format=format_,
                    query=query,
                    decision=decision,
                    source_present=present,
                    source_value=len(matches),
                    output_value=output_value,
                    depth=depth,
                )
            )
            for index, item in enumerate(matches):
                _collect_rows(
                    binding.children,
                    purpose,
                    item,
                    format_,
                    rows,
                    prefix=f"{name}[{index}].",
                    depth=depth + 1,
                )
            continue

        present, source_value = _raw_scalar_value(binding, matches)
        if not allowed:
            decision = AccessDecision.DENIED
            output_value = None
        elif present:
            decision = AccessDecision.VISIBLE
            output_value = source_value
        else:
            decision = AccessDecision.MISSING
            output_value = None
        rows.append(
            ReconciledField(
                name=name,
                format=format_,
                query=query,
                decision=decision,
                source_present=present,
                source_value=source_value,
                output_value=output_value,
                depth=depth,
            )
        )
