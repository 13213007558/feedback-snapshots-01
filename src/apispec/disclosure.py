"""Provenance-aware descriptions and disclosure policies.

Descriptions in a generated specification may come from different sources:
the model itself (schema and field metadata), or a plugin that adds text for
internal diagnostics. A :class:`Description` carries that source along with
the text, and a :class:`DisclosurePolicy` decides which sources may appear in
a rendered document.

Rendering never mutates the registered components or the input objects. The
policy is applied to a freshly built output dictionary, so one ``APISpec``
instance can render both internal and public documents in any order.
"""

from __future__ import annotations

import typing
from collections.abc import Collection, Iterable, Mapping, MutableMapping

MODEL_SOURCE = "model"
PLUGIN_SOURCE = "plugin"


class Description(str):
    """A description string that remembers where it came from.

    The value behaves like a normal ``str`` for equality, ordering and
    serialization after projection, so existing code that compares rendered
    descriptions to plain strings keeps working.

    :param str value: description text
    :param str source: provenance label, e.g. ``"model"`` or a plugin's
        declared ``description_source``
    """

    source: str

    def __new__(cls, value: str, source: str = MODEL_SOURCE) -> Description:
        obj = super().__new__(cls, value)
        obj.source = source
        return obj

    def __copy__(self) -> Description:
        return type(self)(str(self), source=self.source)

    def __deepcopy__(self, memo: dict) -> Description:
        return type(self)(str(self), source=self.source)

    def __reduce__(self) -> tuple[typing.Any, ...]:
        return (type(self), (str(self), self.source))

    def __repr__(self) -> str:
        return f"Description({str(self)!r}, source={self.source!r})"


class DisclosurePolicy:
    """Select which description sources are published.

    :param allowed_sources: source labels that may be rendered. ``None``
        renders every source (the internal document).
    :param bool allow_untagged: whether plain descriptions without provenance
        are published. Registered descriptions are tagged automatically; this
        mainly covers top-level metadata passed directly to ``APISpec``.
    """

    def __init__(
        self,
        allowed_sources: Collection[str] | None = None,
        *,
        allow_untagged: bool = True,
    ) -> None:
        self.allowed_sources = (
            None if allowed_sources is None else frozenset(allowed_sources)
        )
        self.allow_untagged = allow_untagged

    def allows(self, value: typing.Any) -> bool:
        """Return whether *value* may be rendered under this policy."""
        if not isinstance(value, Description):
            return self.allow_untagged
        if self.allowed_sources is None:
            return True
        return value.source in self.allowed_sources

    def __repr__(self) -> str:
        return (
            f"DisclosurePolicy(allowed_sources={self.allowed_sources!r}, "
            f"allow_untagged={self.allow_untagged!r})"
        )


DisclosureConstraint = (
    DisclosurePolicy
    | str
    | Collection[str]
    | typing.Callable[[str], bool]
    | None
)

#: Render only descriptions that came from the model itself.
PUBLIC_DISCLOSURE = DisclosurePolicy({MODEL_SOURCE})

#: Render descriptions from every source. This is the default, backward
#: compatible behavior.
INTERNAL_DISCLOSURE = DisclosurePolicy(None)


def resolve_policy(
    disclosure: (
        DisclosurePolicy | str | Iterable[str] | typing.Callable[[str], bool] | None
    ),
) -> DisclosurePolicy:
    """Normalize the ``disclosure`` argument accepted by ``to_dict``/``to_yaml``.

    Accepted values are:

    - ``None``, ``"internal"``: render all sources
    - ``"public"``: render model descriptions only
    - another string: allow that single source label
    - an iterable of strings: allow those source labels
    - a :class:`DisclosurePolicy` instance
    - a callable receiving a source label and returning a bool
    """
    if disclosure is None:
        return INTERNAL_DISCLOSURE
    if isinstance(disclosure, DisclosurePolicy):
        return disclosure
    if isinstance(disclosure, str):
        if disclosure == "internal":
            return INTERNAL_DISCLOSURE
        if disclosure == "public":
            return PUBLIC_DISCLOSURE
        return DisclosurePolicy({disclosure})
    if callable(disclosure):
        return _CallablePolicy(disclosure)
    if isinstance(disclosure, Iterable):
        return DisclosurePolicy(disclosure)
    raise TypeError(
        "disclosure must be None, a source name, a collection of source names, "
        "a DisclosurePolicy or a callable"
    )


class _CallablePolicy(DisclosurePolicy):
    def __init__(self, predicate: typing.Callable[[str], bool]) -> None:
        super().__init__(None)
        self._predicate = predicate

    def allows(self, value: typing.Any) -> bool:
        if not isinstance(value, Description):
            return self.allow_untagged
        return bool(self._predicate(value.source))


def tag_descriptions(data: typing.Any, source: str) -> None:
    """Tag every plain description in *data* with *source*, in place.

    Values that already carry a :class:`Description` keep their provenance.
    """
    if isinstance(data, MutableMapping):
        for key, value in data.items():
            if (
                key == "description"
                and isinstance(value, str)
                and not isinstance(value, Description)
            ):
                data[key] = Description(value, source=source)
            else:
                tag_descriptions(value, source)
    elif isinstance(data, list):
        for item in data:
            tag_descriptions(item, source)
    elif isinstance(data, tuple):
        for item in data:
            tag_descriptions(item, source)


def tag_changed_descriptions(
    before: typing.Any, after: typing.Any, source: str
) -> None:
    """Tag descriptions that were added or changed by a helper.

    *before* is a snapshot taken before the helper ran. A description present
    in *after* that is missing from *before*, or whose text differs, is
    considered contributed by the helper and tagged with *source*. Unchanged
    descriptions keep whatever provenance they already had.
    """
    if isinstance(after, MutableMapping):
        previous = before if isinstance(before, Mapping) else {}
        for key, value in after.items():
            if (
                key == "description"
                and isinstance(value, str)
                and not isinstance(value, Description)
            ):
                old = previous.get(key)
                if old is None or str(old) != str(value):
                    after[key] = Description(value, source=source)
            else:
                tag_changed_descriptions(previous.get(key), value, source)
    elif isinstance(after, list):
        previous = before if isinstance(before, list) else []
        for index, item in enumerate(after):
            tag_changed_descriptions(
                previous[index] if index < len(previous) else None, item, source
            )
    elif isinstance(after, tuple):
        previous = before if isinstance(before, tuple) else ()
        for index, item in enumerate(after):
            tag_changed_descriptions(
                previous[index] if index < len(previous) else None, item, source
            )


def project_descriptions(
    data: typing.Any, policy: DisclosurePolicy
) -> typing.Any:
    """Return a copy of *data* with descriptions filtered by *policy*.

    Every published ``Description`` is converted to a plain ``str`` so the
    result is safe to serialize with JSON or YAML. The input is not modified.
    """
    if isinstance(data, Mapping):
        projected: dict[typing.Any, typing.Any] = {}
        for key, value in data.items():
            if key == "description" and not policy.allows(value):
                continue
            projected[key] = project_descriptions(value, policy)
        return projected
    if isinstance(data, list):
        return [project_descriptions(item, policy) for item in data]
    if isinstance(data, tuple):
        return tuple(project_descriptions(item, policy) for item in data)
    if isinstance(data, Description):
        return str(data)
    return data
