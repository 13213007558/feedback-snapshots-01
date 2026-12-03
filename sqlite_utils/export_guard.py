"""
Guard rail for exporting query results to collaborators.

When a query is executed with a list of approved source columns, every
output column is checked against that list based on its *verifiable column
provenance* - the real source column(s) it is derived from, not the alias
the query happens to give it:

- A plain column reference (``name``, ``t.name``, ``name AS anything`` or a
  column produced by ``*``) is allowed only if that source column is
  approved. Renaming an internal column to the same alias as an approved
  one does not make it approved.
- An expression (``views * 2``, ``upper(name)`` ...) is allowed only if
  every column it references is approved. An expression that touches an
  unapproved column is redacted, so derived values cannot leak.
- Anything whose source cannot be verified (unparseable SQL, subqueries,
  ``WITH``/``UNION`` queries, ``count(*)`` ...) is redacted as well, with a
  recognizable marker, before the data is delivered.

Redaction replaces the value in place - columns are never dropped, so
values can never shift into a neighbouring (possibly same-named) column.
CSV and JSON exports share the same per-column decisions.
"""

import enum
import re
from typing import Iterable, List, Optional, Sequence, Set, Tuple

#: Marker used when a value comes from a column that is not approved
REDACTED_NOT_APPROVED = "[redacted: column not approved for export]"

#: Marker used when the source of a value could not be verified
REDACTED_UNKNOWN_SOURCE = "[redacted: column source could not be verified]"


class Decision(enum.Enum):
    "Export decision for a single output column"
    ALLOW = "allow"
    NOT_APPROVED = "not_approved"
    UNKNOWN = "unknown"


_MARKERS = {
    Decision.NOT_APPROVED: REDACTED_NOT_APPROVED,
    Decision.UNKNOWN: REDACTED_UNKNOWN_SOURCE,
}


def apply_export_decisions(
    row: Sequence, decisions: Sequence[Decision]
) -> Tuple:
    """
    Replace any non-allowed values in ``row`` with redaction markers,
    keeping every column in its original position.
    """
    return tuple(
        value if decision is Decision.ALLOW else _MARKERS[decision]
        for value, decision in zip(row, decisions)
    )


# ---------------------------------------------------------------------------
# Minimal SQL tokenizer
# ---------------------------------------------------------------------------

_TOKEN_RE = re.compile(
    r"""
      (?P<ws>\s+)
    | (?P<comment>--[^\n]*|/\*.*?\*/)
    | (?P<string>'(?:[^']|'')*')
    | (?P<qident>"(?:[^"]|"")*"|`(?:[^`]|``)*`|\[[^\]]*\])
    | (?P<number>\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)
    | (?P<param>[:@$][A-Za-z_][A-Za-z0-9_]*|\?\d*)
    | (?P<word>[A-Za-z_][A-Za-z0-9_$]*)
    | (?P<punct>[(),.])
    | (?P<op>.)
    """,
    re.VERBOSE | re.DOTALL,
)


class _Token:
    __slots__ = ("kind", "value")

    def __init__(self, kind: str, value: str):
        self.kind = kind
        self.value = value

    def __repr__(self):  # pragma: no cover - debugging aid
        return f"_Token({self.kind!r}, {self.value!r})"


def _unquote(identifier: str) -> str:
    if identifier.startswith("["):
        return identifier[1:-1]
    inner = identifier[1:-1]
    quote = identifier[0]
    return inner.replace(quote * 2, quote)


def _tokenize(sql: str) -> List[_Token]:
    tokens = []
    for match in _TOKEN_RE.finditer(sql):
        kind = match.lastgroup
        value = match.group()
        if kind in ("ws", "comment"):
            continue
        if kind == "qident":
            value = _unquote(value)
        tokens.append(_Token(kind, value))
    return tokens


# Words that can never be bare column references inside a SELECT expression.
# Deliberately conservative: anything not listed here is treated as a column
# reference, which fails closed (redaction) rather than leaking data.
_KEYWORDS = {
    "SELECT",
    "FROM",
    "WHERE",
    "AS",
    "DISTINCT",
    "ALL",
    "CASE",
    "WHEN",
    "THEN",
    "ELSE",
    "END",
    "AND",
    "OR",
    "NOT",
    "NULL",
    "IS",
    "IN",
    "LIKE",
    "GLOB",
    "REGEXP",
    "MATCH",
    "BETWEEN",
    "EXISTS",
    "CAST",
    "COLLATE",
    "ESCAPE",
    "ISNULL",
    "NOTNULL",
    "TRUE",
    "FALSE",
    "CURRENT_DATE",
    "CURRENT_TIME",
    "CURRENT_TIMESTAMP",
    "UNION",
    "INTERSECT",
    "EXCEPT",
    "VALUES",
    "WITH",
    "RECURSIVE",
    "OVER",
    "PARTITION",
    "ROWS",
    "RANGE",
    "GROUPS",
    "UNBOUNDED",
    "PRECEDING",
    "FOLLOWING",
    "CURRENT",
    "ROW",
    "TIES",
    "OTHERS",
    "EXCLUDE",
    "FILTER",
    "WINDOW",
    "ASC",
    "DESC",
    "ORDER",
    "BY",
    "GROUP",
    "HAVING",
    "LIMIT",
    "OFFSET",
    "JOIN",
    "LEFT",
    "RIGHT",
    "INNER",
    "OUTER",
    "CROSS",
    "FULL",
    "NATURAL",
    "ON",
    "USING",
}

# Compound queries make per-column provenance unverifiable
_COMPOUND = {"UNION", "INTERSECT", "EXCEPT"}


def _is_word(token: _Token, word: str) -> bool:
    return token.kind == "word" and token.value.upper() == word


def _is_ident(token: _Token) -> bool:
    return token.kind in ("word", "qident") and not (
        token.kind == "word" and token.value.upper() in _KEYWORDS
    )


# ---------------------------------------------------------------------------
# SELECT list analysis
# ---------------------------------------------------------------------------

# Item kinds: ("column", source_name) | ("star",) | ("expr", refs) | ("unknown",)


def _parse_select_items(sql: str) -> Optional[List[Tuple]]:
    """
    Split the SELECT list of a simple ``SELECT ...`` query into items.

    Returns None if the query shape cannot be verified.
    """
    tokens = _tokenize(sql)
    if not tokens or not _is_word(tokens[0], "SELECT"):
        return None
    # Compound queries (at any top-level position) are not verifiable
    depth = 0
    for token in tokens:
        if token.kind == "punct" and token.value == "(":
            depth += 1
        elif token.kind == "punct" and token.value == ")":
            depth -= 1
        elif (
            depth == 0
            and token.kind == "word"
            and token.value.upper() in _COMPOUND
        ):
            return None
    i = 1
    # Skip SELECT modifiers
    while i < len(tokens) and tokens[i].kind == "word" and tokens[i].value.upper() in (
        "DISTINCT",
        "ALL",
    ):
        i += 1
    items: List[List[_Token]] = []
    current: List[_Token] = []
    depth = 0
    while i < len(tokens):
        token = tokens[i]
        if token.kind == "punct" and token.value == "(":
            depth += 1
        elif token.kind == "punct" and token.value == ")":
            depth -= 1
            if depth < 0:
                return None
        if depth == 0:
            if token.kind == "punct" and token.value == ",":
                items.append(current)
                current = []
                i += 1
                continue
            if token.kind == "word" and token.value.upper() == "FROM":
                break
            if token.kind == "op" and token.value == ";":
                break
        current.append(token)
        i += 1
    if depth != 0:
        return None
    if current:
        items.append(current)
    if not items or any(not item for item in items):
        return None
    return [_classify_item(item) for item in items]


def _strip_alias(tokens: List[_Token]) -> Optional[List[_Token]]:
    "Remove a trailing AS alias / implicit alias from a select item"
    depth = 0
    as_index = None
    for idx, token in enumerate(tokens):
        if token.kind == "punct" and token.value == "(":
            depth += 1
        elif token.kind == "punct" and token.value == ")":
            depth -= 1
        elif depth == 0 and _is_word(token, "AS"):
            as_index = idx
    if as_index is not None:
        if as_index == len(tokens) - 1 or tokens[as_index + 1].kind not in (
            "word",
            "qident",
            "string",
        ):
            return None
        return tokens[:as_index]
    # Implicit alias: "<expr> identifier" where the identifier follows a
    # completed value (word/quoted ident/number/string/closing paren) and is
    # not itself a keyword or part of a qualified name
    if len(tokens) >= 2:
        last, prev = tokens[-1], tokens[-2]
        if (
            _is_ident(last)
            and not (prev.kind == "punct" and prev.value == ".")
            and (
                prev.kind in ("number", "string", "param")
                or (prev.kind == "punct" and prev.value == ")")
                or _is_ident(prev)
            )
        ):
            return tokens[:-1]
    return tokens


def _classify_item(tokens: List[_Token]) -> Tuple:
    expr = _strip_alias(tokens)
    if not expr:
        return ("unknown",)
    # Plain (possibly qualified) column reference: ident ("." ident)*
    if all(
        t.kind in ("word", "qident") or (t.kind == "punct" and t.value == ".")
        for t in expr
    ):
        idents = [t for t in expr if t.kind in ("word", "qident")]
        dots = [t for t in expr if t.kind == "punct"]
        if (
            idents
            and len(dots) == len(idents) - 1
            and expr[0].kind in ("word", "qident")
            and all(_is_ident(t) for t in idents)
        ):
            return ("column", idents[-1].value)
    # Star expansion: * or ident.*
    if expr[-1].kind == "op" and expr[-1].value == "*":
        rest = expr[:-1]
        if not rest or (
            len(rest) == 2
            and rest[0].kind in ("word", "qident")
            and rest[1].kind == "punct"
            and rest[1].value == "."
        ):
            return ("star",)
        return ("unknown",)
    refs, unknown = _expression_refs(expr)
    if unknown:
        return ("unknown",)
    return ("expr", refs)


def _expression_refs(tokens: List[_Token]) -> Tuple[Set[str], bool]:
    """
    Collect column references from an expression.

    Returns (refs, unknown) - unknown is True if the expression contains
    anything whose provenance cannot be verified (subqueries, ``*``).
    """
    refs: Set[str] = set()
    unknown = False
    for idx, token in enumerate(tokens):
        prev = tokens[idx - 1] if idx else None
        nxt = tokens[idx + 1] if idx + 1 < len(tokens) else None
        if token.kind in ("string", "number", "param"):
            continue
        if token.kind == "qident":
            if nxt is not None and nxt.kind == "punct" and nxt.value == "(":
                continue  # quoted function name
            if nxt is not None and nxt.kind == "punct" and nxt.value == ".":
                continue  # qualifier part of a qualified name
            refs.add(token.value)
            continue
        if token.kind == "word":
            upper = token.value.upper()
            if upper in _KEYWORDS:
                if upper == "SELECT":
                    unknown = True  # subquery - provenance not verifiable
                continue
            if nxt is not None and nxt.kind == "punct" and nxt.value == "(":
                continue  # function name
            if nxt is not None and nxt.kind == "punct" and nxt.value == ".":
                continue  # qualifier part of a qualified name
            refs.add(token.value)
            continue
        if token.kind == "op" and token.value == "*":
            # Multiplication if preceded by a value, anything else (count(*),
            # t.*) cannot be verified
            if prev is None or not (
                prev.kind in ("word", "qident", "number", "string", "param")
                or (prev.kind == "punct" and prev.value == ")")
            ):
                unknown = True
    return refs, unknown


# ---------------------------------------------------------------------------
# Planning
# ---------------------------------------------------------------------------


def plan_export_decisions(
    sql: str, headers: Sequence[str], approved_columns: Iterable[str]
) -> List[Decision]:
    """
    Decide, for each output column of ``sql`` (named by ``headers``), whether
    its values may be exported given the ``approved_columns`` allowlist.

    The returned list has one :class:`Decision` per header, in order.
    """
    approved = {column.lower() for column in approved_columns}
    items = _parse_select_items(sql)
    if items is None:
        return [Decision.UNKNOWN] * len(headers)
    star_count = sum(1 for item in items if item[0] == "star")
    non_star = len(items) - star_count
    if star_count > 1 or non_star > len(headers):
        return [Decision.UNKNOWN] * len(headers)
    star_width = len(headers) - non_star
    if star_count and star_width <= 0:
        return [Decision.UNKNOWN] * len(headers)
    if not star_count and non_star != len(headers):
        return [Decision.UNKNOWN] * len(headers)
    decisions: List[Decision] = []
    header_iter = iter(headers)
    for item in items:
        kind = item[0]
        if kind == "star":
            # SQLite names star-expanded columns after their source columns,
            # so the header itself is the verifiable source identity
            for _ in range(star_width):
                header = next(header_iter)
                decisions.append(
                    Decision.ALLOW
                    if header.lower() in approved
                    else Decision.NOT_APPROVED
                )
        elif kind == "column":
            next(header_iter)
            decisions.append(
                Decision.ALLOW
                if item[1].lower() in approved
                else Decision.NOT_APPROVED
            )
        elif kind == "expr":
            next(header_iter)
            refs = item[1]
            decisions.append(
                Decision.ALLOW
                if all(ref.lower() in approved for ref in refs)
                else Decision.NOT_APPROVED
            )
        else:
            next(header_iter)
            decisions.append(Decision.UNKNOWN)
    return decisions
