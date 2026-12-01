from __future__ import annotations

from contextvars import ContextVar
from functools import lru_cache, singledispatch
from typing import TYPE_CHECKING, Any, Callable, Generic, Literal, TypeVar

from attrs import Factory, define

from ._compat import TypeAlias
from .fns import Predicate

if TYPE_CHECKING:
    from .converters import BaseConverter

#: Whether a hook (factory) is currently being produced, as opposed to a hook
#: being executed. Registrations made while producing hooks are part of making
#: the current conversion work and stay visible to it.
_hook_generation: ContextVar[bool] = ContextVar(
    "cattrs_hook_generation", default=False
)


def in_hook_generation() -> bool:
    """Are we currently producing a hook instead of running one?"""
    return _hook_generation.get()


class _RuleFrame:
    """The rules a single conversion started with.

    A frame is created for every top-level conversion. Rules are only copied
    into it (copy-on-write) when a registration happens while the conversion is
    running, so ordinary conversions don't pay for the copying.
    """

    __slots__ = (
        "converter",
        "depth",
        "frozen",
        "previous",
        "structure",
        "union_struct_registry",
        "unstructure",
    )

    def __init__(self, converter: BaseConverter) -> None:
        self.converter = converter
        self.depth = 1
        self.frozen = False
        self.previous: _RuleFrame | None = None
        self.unstructure: MultiStrategyDispatch | None = None
        self.structure: MultiStrategyDispatch | None = None
        self.union_struct_registry: dict[Any, Any] | None = None


_rule_frame: ContextVar[_RuleFrame | None] = ContextVar(
    "cattrs_rule_frame", default=None
)


def active_rule_frame(converter: BaseConverter) -> _RuleFrame | None:
    """Get the rule frame of the current conversion, if any."""
    frame = _rule_frame.get()
    while frame is not None:
        if frame.converter is converter:
            return frame
        frame = frame.previous
    return None


def enter_rule_batch(converter: BaseConverter) -> tuple[_RuleFrame, bool]:
    """Enter a conversion, returning its frame and whether it's the outermost one."""
    frame = active_rule_frame(converter)
    if frame is not None:
        frame.depth += 1
        return frame, False

    frame = _RuleFrame(converter)
    frame.previous = _rule_frame.get()
    converter._active_rule_frames.append(frame)
    _rule_frame.set(frame)
    return frame, True


def exit_rule_batch(
    converter: BaseConverter, frame: _RuleFrame, outermost: bool
) -> None:
    """Exit a conversion."""
    if not outermost:
        frame.depth -= 1
        return

    converter._active_rule_frames.remove(frame)
    if frame.frozen and not any(f.frozen for f in converter._active_rule_frames):
        converter._unstructure_func.restore_dispatch_wrapper()
        converter._structure_func.restore_dispatch_wrapper()
    _rule_frame.set(frame.previous)


def freeze_rule_batch(converter: BaseConverter) -> None:
    """Copy the current rules into every conversion already in flight.

    Afterwards the live converter may be updated without changing those
    conversions: they'll keep dispatching against the copies.
    """
    for frame in tuple(converter._active_rule_frames):
        if not frame.frozen:
            _freeze_frame(frame)


def _freeze_frame(frame: _RuleFrame) -> None:
    """Freeze a single rule frame."""
    if frame.frozen:
        return

    converter = frame.converter
    if frame not in converter._active_rule_frames:
        # The conversion finished in the meantime; nothing to freeze.
        return

    frame.unstructure = converter._unstructure_func.clone()
    frame.structure = converter._structure_func.clone()
    frame.union_struct_registry = dict(converter._union_struct_registry)
    frame.frozen = True
    converter._unstructure_func.install_dispatch_wrapper()
    converter._structure_func.install_dispatch_wrapper()


def rule_registration_dispatch(
    converter: BaseConverter, direction: Literal["structure", "unstructure"]
) -> MultiStrategyDispatch:
    """Pick the dispatch registry a registration should mutate.

    A rule update made while a conversion is running belongs to the next
    generation: active conversions are frozen first and the update goes to the
    live converter.

    Registrations made while producing a hook are part of the conversion that
    requested the hook. If that conversion already pinned its rules, the hook
    is generated into the pinned generation, so it never sees or leaks a newer
    rule set.
    """
    attr = "_unstructure_func" if direction == "unstructure" else "_structure_func"

    if in_hook_generation():
        frame = active_rule_frame(converter)
        if frame is not None and frame.frozen:
            snapshot = (
                frame.unstructure if direction == "unstructure" else frame.structure
            )
            if snapshot is not None:
                return snapshot
        return getattr(converter, attr)

    freeze_rule_batch(converter)
    return getattr(converter, attr)


def read_union_registry(converter: BaseConverter) -> dict[Any, Any]:
    """The union structure hooks visible to the current conversion."""
    frame = active_rule_frame(converter)
    if frame is not None and frame.union_struct_registry is not None:
        return frame.union_struct_registry
    return converter._union_struct_registry


def rule_registration_union_registry(converter: BaseConverter) -> dict[Any, Any]:
    """Pick the union hook registry a registration should mutate."""
    if in_hook_generation():
        frame = active_rule_frame(converter)
        if (
            frame is not None
            and frame.frozen
            and frame.union_struct_registry is not None
        ):
            return frame.union_struct_registry
        return converter._union_struct_registry

    freeze_rule_batch(converter)
    return converter._union_struct_registry


TargetType: TypeAlias = Any
UnstructuredValue: TypeAlias = Any
StructuredValue: TypeAlias = Any

StructureHook: TypeAlias = Callable[[UnstructuredValue, TargetType], StructuredValue]
UnstructureHook: TypeAlias = Callable[[StructuredValue], UnstructuredValue]

Hook = TypeVar("Hook", StructureHook, UnstructureHook)
HookFactory: TypeAlias = Callable[[TargetType], Hook]


@define
class _DispatchNotFound:
    """A dummy object to help signify a dispatch not found."""


class _CachedDispatch:
    """A conversion-aware wrapper around the dispatch cache.

    It is only installed on a dispatch while some conversion has pinned its
    rules generation. Lookups made by such a conversion are served by its
    generation; everything else still goes through the regular ``lru_cache``.
    """

    __slots__ = ("_cached", "_is_unstructure", "_owner")

    def __init__(
        self,
        owner: MultiStrategyDispatch,
        cached: Callable[[TargetType], Hook],
    ) -> None:
        self._owner = owner
        self._cached = cached
        self._is_unstructure = owner._is_unstructure

    def __call__(self, typ: TargetType) -> Hook:
        frame = _rule_frame.get()
        while frame is not None:
            if (
                frame.frozen
                and frame.converter is self._owner._function_dispatch._converter
            ):
                own = frame.unstructure if self._is_unstructure else frame.structure
                if own is not None and own is not self._owner:
                    try:
                        return own.dispatch(typ)
                    except RecursionError:
                        # Cyclic types fall back to the live late binding.
                        break
            frame = frame.previous
        return self._cached(typ)

    def cache_clear(self) -> None:
        self._cached.cache_clear()

    def cache_info(self) -> Any:
        return self._cached.cache_info()

    def cache_parameters(self) -> Any:
        return self._cached.cache_parameters()


@define
class FunctionDispatch:
    """
    FunctionDispatch is similar to functools.singledispatch, but
    instead dispatches based on functions that take the type of the
    first argument in the method, and return True or False.

    objects that help determine dispatch should be instantiated objects.

    :param converter: A converter to be used for factories that require converters.

    ..  versionchanged:: 24.1.0
        Support for factories that require converters, hence this requires a
        converter when creating.
    """

    _converter: BaseConverter
    _handler_pairs: list[tuple[Predicate, Callable[[Any, Any], Any], bool, bool]] = (
        Factory(list)
    )

    def register(
        self,
        predicate: Predicate,
        func: Callable[..., Any],
        is_generator=False,
        takes_converter=False,
    ) -> None:
        self._handler_pairs.insert(0, (predicate, func, is_generator, takes_converter))

    def dispatch(self, typ: Any) -> Callable[..., Any] | None:
        """
        Return the appropriate handler for the object passed.
        """
        for can_handle, handler, is_generator, takes_converter in self._handler_pairs:
            # can handle could raise an exception here
            # such as issubclass being called on an instance.
            # it's easier to just ignore that case.
            try:
                ch = can_handle(typ)
            except Exception:  # noqa: S112
                continue
            if ch:
                if is_generator:
                    token = _hook_generation.set(True)
                    try:
                        if takes_converter:
                            return handler(typ, self._converter)
                        return handler(typ)
                    finally:
                        _hook_generation.reset(token)

                return handler

        return None

    def get_num_fns(self) -> int:
        return len(self._handler_pairs)

    def copy_to(self, other: FunctionDispatch, skip: int = 0) -> None:
        other._handler_pairs = self._handler_pairs[:-skip] + other._handler_pairs


@define(init=False)
class MultiStrategyDispatch(Generic[Hook]):
    """
    MultiStrategyDispatch uses a combination of exact-match dispatch,
    singledispatch, and FunctionDispatch.

    :param fallback_factory: A hook factory to be called when a hook cannot be
        produced.
    :param converter: A converter to be used for factories that require converters.

    .. versionchanged:: 23.2.0
        Fallbacks are now factories.
    .. versionchanged:: 24.1.0
        Support for factories that require converters, hence this requires a
        converter when creating.
    """

    _fallback_factory: HookFactory[Hook]
    _direct_dispatch: dict[TargetType, Hook]
    _function_dispatch: FunctionDispatch
    _single_dispatch: Any
    _is_unstructure: bool
    dispatch: Callable[[TargetType], Hook]

    def __init__(
        self,
        fallback_factory: HookFactory[Hook],
        converter: BaseConverter,
        is_unstructure: bool = False,
    ) -> None:
        self._fallback_factory = fallback_factory
        self._direct_dispatch = {}
        self._function_dispatch = FunctionDispatch(converter)
        self._single_dispatch = singledispatch(_DispatchNotFound)
        self._is_unstructure = is_unstructure
        self.dispatch = lru_cache(maxsize=None)(self._dispatch_without_caching)

    def install_dispatch_wrapper(self) -> None:
        """Route cache lookups through the pinned-generation check."""
        if not isinstance(self.dispatch, _CachedDispatch):
            self.dispatch = _CachedDispatch(self, self.dispatch)

    def restore_dispatch_wrapper(self) -> None:
        """Restore the plain cached dispatch."""
        if isinstance(self.dispatch, _CachedDispatch):
            self.dispatch = self.dispatch._cached

    def dispatch_without_caching(self, typ: TargetType) -> Hook:
        """Dispatch on the type but without caching the result."""
        frame = active_rule_frame(self._function_dispatch._converter)
        if frame is not None and frame.frozen:
            own = frame.unstructure if self._is_unstructure else frame.structure
            if own is not None and own is not self:
                try:
                    return own.dispatch_without_caching(typ)
                except RecursionError:
                    pass
        return self._dispatch_without_caching(typ)

    def _dispatch_without_caching(self, typ: TargetType) -> Hook:
        try:
            dispatch = self._single_dispatch.dispatch(typ)
            if dispatch is not _DispatchNotFound:
                return dispatch
        except Exception:  # noqa: S110
            pass

        direct_dispatch = self._direct_dispatch.get(typ)
        if direct_dispatch is not None:
            return direct_dispatch

        res = self._function_dispatch.dispatch(typ)
        return res if res is not None else self._fallback_factory(typ)

    def register_cls_list(self, cls_and_handler, direct: bool = False) -> None:
        """Register a class to direct or singledispatch."""
        for cls, handler in cls_and_handler:
            if direct:
                self._direct_dispatch[cls] = handler
            else:
                self._single_dispatch.register(cls, handler)
                self.clear_direct()
        self.dispatch.cache_clear()

    def register_func_list(
        self,
        pred_and_handler: list[
            tuple[Predicate, Any]
            | tuple[Predicate, Any, bool]
            | tuple[Predicate, Callable[[Any, BaseConverter], Any], Literal["extended"]]
        ],
    ):
        """
        Register a predicate function to determine if the handler
        should be used for the type.

        :param pred_and_handler: The list of predicates and their associated
            handlers. If a handler is registered in `extended` mode, it's a
            factory that requires a converter.
        """
        for tup in pred_and_handler:
            if len(tup) == 2:
                func, handler = tup
                self._function_dispatch.register(func, handler)
            else:
                func, handler, is_gen = tup
                if is_gen == "extended":
                    self._function_dispatch.register(
                        func, handler, is_generator=is_gen, takes_converter=True
                    )
                else:
                    self._function_dispatch.register(func, handler, is_generator=is_gen)
        self.clear_direct()
        self.dispatch.cache_clear()

    def clear_direct(self) -> None:
        """Clear the direct dispatch."""
        self._direct_dispatch.clear()

    def clear_cache(self) -> None:
        """Clear all caches."""
        self._direct_dispatch.clear()
        self.dispatch.cache_clear()

    def get_num_fns(self) -> int:
        return self._function_dispatch.get_num_fns()

    def clone(self) -> MultiStrategyDispatch:
        """Create an independent copy of this dispatch state.

        The clone has its own registries and caches, so later registrations
        on either object don't affect the other. This is used to keep a rules
        generation stable for the duration of a single conversion.
        """
        res = MultiStrategyDispatch(
            self._fallback_factory,
            self._function_dispatch._converter,
            is_unstructure=self._is_unstructure,
        )
        res._direct_dispatch = dict(self._direct_dispatch)
        res._function_dispatch._handler_pairs = list(
            self._function_dispatch._handler_pairs
        )
        for cls, fn in self._single_dispatch.registry.items():
            res._single_dispatch.register(cls, fn)
        return res

    def copy_to(self, other: MultiStrategyDispatch, skip: int = 0) -> None:
        self._function_dispatch.copy_to(other._function_dispatch, skip=skip)
        for cls, fn in self._single_dispatch.registry.items():
            other._single_dispatch.register(cls, fn)
        other.clear_cache()
