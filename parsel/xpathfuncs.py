from __future__ import annotations

import re
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any, Self

from lxml import etree
from w3lib.html import HTML5_WHITESPACE

from .selector import _compile_xpath

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Mapping
    from types import TracebackType

regex = f"[{HTML5_WHITESPACE}]+"
replace_html5_whitespaces = re.compile(regex).sub


def _global_default_func_names() -> set[str]:
    """Return the bare names currently in lxml's global default namespace."""
    return {
        name.decode("utf-8") if isinstance(name, bytes) else str(name)
        for name, _func in etree.FunctionNamespace(None).items()
    }


def set_xpathfunc(fname: str, func: Callable | None) -> None:  # type: ignore[type-arg]
    """Register a custom extension function to use in XPath expressions.

    The function ``func`` registered under ``fname`` identifier will be called
    for every matching node, being passed a ``context`` parameter as well as
    any parameters passed from the corresponding XPath expression.

    If ``func`` is ``None``, the extension function will be removed.

    This registers the function in the process-global XPath function
    namespace, so it is visible to every :class:`~parsel.Selector` and stays
    registered until :func:`set_xpathfunc` is called again with ``None``.
    For registrations that must be limited to one selector and its derived
    results, use :class:`XPathFuncScope` via
    :meth:`parsel.Selector.xpathfunc_scope` instead.

    See more `in lxml documentation`_.

    .. _`in lxml documentation`: https://lxml.de/extensions.html#xpath-extension-functions

    """
    ns_fns = etree.FunctionNamespace(None)
    if func is not None:
        ns_fns[fname] = func
    else:
        del ns_fns[fname]
        # Compiled expressions keep resolving functions that were registered
        # when they were first evaluated.
        _compile_xpath.cache_clear()


class XPathFuncRegistration:
    """Handle for a single :meth:`XPathFuncScope.register` registration.

    Call :meth:`unregister` to remove the function from its scope, or use the
    handle as a context manager so that the registration is exited when the
    ``with`` block ends.
    """

    __slots__ = ("_active", "_name", "_scope", "_token")

    def __init__(self, scope: XPathFuncScope, name: str, token: int) -> None:
        self._scope = scope
        self._name = name
        self._token = token
        self._active = True

    @property
    def name(self) -> str:
        """Name under which the function was registered."""
        return self._name

    def unregister(self) -> None:
        """Remove this registration from its scope.

        Calling this more than once, or after the scope itself was closed,
        has no additional effect.
        """
        if self._active:
            self._scope._unregister(self._name, self._token)
            self._active = False

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.unregister()

    def __repr__(self) -> str:
        state = "active" if self._active else "unregistered"
        return f"<XPathFuncRegistration name={self._name!r} {state}>"


class XPathFuncScope:
    """A private, explicitly closable scope for XPath extension functions.

    A scope is attached to a :class:`~parsel.Selector` and shared by every
    selector derived from it through :meth:`parsel.Selector.xpath` and
    :meth:`parsel.Selector.css`. Functions registered in the scope are passed
    to lxml as per-evaluator ``extensions``: they are never added to the
    process-global XPath function namespace, so different scopes may register
    functions under the same name with independent rules and lifetimes.

    Create one with :meth:`parsel.Selector.xpathfunc_scope`, register functions
    with :meth:`register`, and end the scope with :meth:`close` or by using it
    as a context manager. Individual registrations can be exited early through
    the :class:`XPathFuncRegistration` handle returned by :meth:`register`.
    """

    __slots__ = ("_funcs", "_next_token", "_tokens")

    def __init__(self) -> None:
        self._funcs: dict[str, Callable[..., Any]] = {}
        self._tokens: dict[str, int] = {}
        self._next_token = 0

    def register(self, name: str, func: Callable[..., Any]) -> XPathFuncRegistration:
        """Register ``func`` under ``name`` in this scope.

        Registering a name that is already registered replaces its function;
        the handle of the previous registration then no longer removes the new
        function when it is unregistered.
        """
        if not isinstance(name, str) or not name:
            raise ValueError("XPath extension function name must be a non-empty string")
        if not callable(func):
            raise TypeError("XPath extension function must be callable")
        if name in _global_default_func_names():
            # lxml resolves a bare-name function from the process-global
            # default namespace before the per-evaluator ``extensions`` map,
            # so such a registration would not be confined to this scope.
            raise ValueError(
                f"XPath extension function {name!r} is already registered in "
                "the process-global XPath function namespace; a scoped "
                "function cannot shadow it for the same bare name. Remove "
                "the global registration with set_xpathfunc(name, None) "
                "first, or register the scoped function under another name."
            )
        self._next_token += 1
        token = self._next_token
        self._funcs[name] = func
        self._tokens[name] = token
        return XPathFuncRegistration(self, name, token)

    @contextmanager
    def registered(
        self, functions: Mapping[str, Callable[..., Any]]
    ) -> Iterator[XPathFuncScope]:
        """Register a mapping of functions for the duration of a ``with`` block.

        On exit, the registrations made by this block are removed. A function
        of the same name that was already registered in the scope is restored
        instead of being lost.
        """
        snapshots = {name: self._snapshot(name) for name in functions}
        registrations = [self.register(name, func) for name, func in functions.items()]
        try:
            yield self
        finally:
            for registration in reversed(registrations):
                registration.unregister()
            for name, snapshot in snapshots.items():
                self._restore(name, snapshot)

    def unregister(self, name: str) -> None:
        """Remove the function registered under ``name``, if any."""
        self._funcs.pop(name, None)
        self._tokens.pop(name, None)

    def _snapshot(self, name: str) -> tuple[Callable[..., Any], int] | None:
        """Return the current registration of ``name`` for later restoration."""
        if name in self._funcs:
            return self._funcs[name], self._tokens[name]
        return None

    def _restore(
        self,
        name: str,
        snapshot: tuple[Callable[..., Any], int] | None,
    ) -> None:
        """Restore a registration captured with :meth:`_snapshot`."""
        if snapshot is None:
            self.unregister(name)
        else:
            self._funcs[name], self._tokens[name] = snapshot

    def _unregister(self, name: str, token: int) -> None:
        if self._tokens.get(name) == token:
            self.unregister(name)

    def close(self) -> None:
        """Exit the scope by removing every function registered in it.

        The scope object stays usable afterwards: new functions can be
        registered to start another registration window on the same
        selector tree.
        """
        self._funcs.clear()
        self._tokens.clear()

    def extensions(self) -> dict[tuple[str | None, str], Callable[..., Any]]:
        """Return the lxml ``extensions`` mapping for the current functions."""
        extensions: dict[tuple[str | None, str], Callable[..., Any]] = {}
        for name, func in self._funcs.items():
            extensions[(None, name)] = func
        return extensions

    def __contains__(self, name: object) -> bool:
        return name in self._funcs

    def __iter__(self) -> Iterator[str]:
        return iter(self._funcs)

    def __len__(self) -> int:
        return len(self._funcs)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"<XPathFuncScope functions={sorted(self._funcs)!r}>"


def setup() -> None:
    set_xpathfunc("has-class", has_class)


def has_class(context: Any, *classes: str) -> bool:
    """has-class function.

    Return True if all ``classes`` are present in element's class attr.

    """
    if not context.eval_context.get("args_checked"):
        if not classes:
            raise ValueError("XPath error: has-class must have at least 1 argument")
        for c in classes:
            if not isinstance(c, str):
                raise ValueError("XPath error: has-class arguments must be strings")  # noqa: TRY004
        context.eval_context["args_checked"] = True

    node_cls = context.context_node.get("class")
    if node_cls is None:
        return False
    node_cls = " " + node_cls + " "
    node_cls = replace_html5_whitespaces(" ", node_cls)
    return all(" " + cls + " " in node_cls for cls in classes)
