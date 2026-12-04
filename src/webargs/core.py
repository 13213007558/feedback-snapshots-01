from __future__ import annotations

import collections.abc
import functools
import hashlib
import inspect
import json
import logging
import typing
import weakref

import marshmallow as ma
from marshmallow import ValidationError
from marshmallow.utils import missing

from webargs.multidictproxy import MultiDictProxy

if typing.TYPE_CHECKING:
    from webargs._types import (
        ArgMap,
        ArgMapCallable,
        AsyncErrorHandler,
        CallableList,
        ErrorHandler,
        ValidateArg,
    )

logger = logging.getLogger(__name__)


__all__ = [
    "ValidationError",
    "Parser",
    "missing",
    "parse_json",
    "BodyDigest",
    "BodyReadError",
    "BodyReadState",
]


# a type var for library-provided request types
Request = typing.TypeVar("Request")
# generic type var with no particular meaning
T = typing.TypeVar("T")
# type var for callables, to make type-preserving decorators
C = typing.TypeVar("C", bound=typing.Callable[..., typing.Any])

# type var for multidict proxy classes
MultiDictProxyT = typing.TypeVar("MultiDictProxyT", bound=MultiDictProxy)

# type var for a callable which is an error handler
# used to ensure that the error_handler decorator is type preserving
ErrorHandlerT = typing.TypeVar("ErrorHandlerT", bound="ErrorHandler")


# a value used as the default for arguments, so that when `None` is passed, it
# can be distinguished from the default value
_UNKNOWN_DEFAULT_PARAM = "_default"

DEFAULT_VALIDATION_STATUS: int = 422


def _record_arg_name(f: typing.Callable[..., typing.Any], argname: str | None) -> None:
    if argname is None:
        return
    if not hasattr(f, "__webargs_argnames__"):
        f.__webargs_argnames__ = ()  # type: ignore[attr-defined]
    f.__webargs_argnames__ += (argname,)  # type: ignore[attr-defined]


def _iscallable(x: typing.Any) -> bool:
    # workaround for
    #   https://github.com/python/mypy/issues/9778
    return callable(x)


def _callable_or_raise(obj: T | None) -> T | None:
    """Makes sure an object is callable if it is not ``None``. If not
    callable, a ValueError is raised.
    """
    if obj and not _iscallable(obj):
        raise ValueError(f"{obj!r} is not callable.")
    return obj


def get_mimetype(content_type: str) -> str:
    return content_type.split(";")[0].strip()


# Adapted from werkzeug:
# https://github.com/mitsuhiko/werkzeug/blob/master/werkzeug/wrappers.py
def is_json(mimetype: str | None) -> bool:
    """Indicates if this mimetype is JSON or not.  By default a request
    is considered to include JSON data if the mimetype is
    ``application/json`` or ``application/*+json``.
    """
    if not mimetype:
        return False
    if ";" in mimetype:  # Allow Content-Type header to be passed
        mimetype = get_mimetype(mimetype)
    if mimetype == "application/json":
        return True
    if mimetype.startswith("application/") and mimetype.endswith("+json"):
        return True
    return False


def parse_json(s: typing.AnyStr, *, encoding: str = "utf-8") -> typing.Any:
    if isinstance(s, str):
        decoded = s
    else:
        try:
            decoded = s.decode(encoding)
        except UnicodeDecodeError as exc:
            raise json.JSONDecodeError(
                f"Bytes decoding error : {exc.reason}",
                doc=str(exc.object),
                pos=exc.start,
            ) from exc
    return json.loads(decoded)


#: Number of leading bytes of a recovered partial body retained in a digest
#: preview for diagnostics. The full partial bytes stay attached to the
#: :class:`BodyReadError`; the digest itself is bounded metadata.
BODY_DIGEST_PREVIEW_SIZE: int = 64


class BodyDigest:
    """A bounded, approvable summary of one body-read outcome.

    A request body has only one consumption opportunity. Once the underlying
    stream has been read, every later consumer is handed either the cached
    complete body or this digest of the interrupted read -- never a second
    stream read. The digest records enough facts to tell a partial body from a
    complete one (completion flag, byte length, content hash and read counts)
    without exposing an unbounded transcript.
    """

    __slots__ = (
        "algorithm",
        "complete",
        "length",
        "sha256",
        "read_calls",
        "data_chunks",
        "chunk_size",
        "preview",
    )

    def __init__(
        self,
        *,
        body: bytes,
        complete: bool,
        read_calls: int,
        data_chunks: int,
        chunk_size: int,
        preview_size: int = BODY_DIGEST_PREVIEW_SIZE,
    ) -> None:
        self.algorithm = "sha256"
        self.complete = complete
        self.length = len(body)
        self.sha256 = hashlib.sha256(body).hexdigest()
        self.read_calls = read_calls
        self.data_chunks = data_chunks
        self.chunk_size = chunk_size
        self.preview = body[:preview_size]

    def to_dict(self) -> dict[str, typing.Any]:
        """Return a JSON-serializable copy of the digest."""
        return {
            "algorithm": self.algorithm,
            "complete": self.complete,
            "length": self.length,
            "sha256": self.sha256,
            "read_calls": self.read_calls,
            "data_chunks": self.data_chunks,
            "chunk_size": self.chunk_size,
            "preview": self.preview.decode("utf-8", errors="replace"),
        }

    def __repr__(self) -> str:
        return (
            "BodyDigest("
            f"complete={self.complete!r}, length={self.length}, "
            f"read_calls={self.read_calls}, data_chunks={self.data_chunks}, "
            f"sha256={self.sha256[:12]}...)"
        )


class BodyReadError(Exception):
    """Raised when a request body stream cannot be consumed to completion.

    The bytes recovered before the interruption are kept as
    :attr:`partial_body` so that diagnostic handlers can distinguish a
    truncated, unusable body from a complete one. The stream itself has already
    been consumed up to the failure point and must not be read again.
    """

    def __init__(
        self,
        message: str,
        *,
        partial_body: bytes = b"",
        read_calls: int = 0,
        data_chunks: int = 0,
        chunk_size: int = 0,
        cause: BaseException | None = None,
    ) -> None:
        super().__init__(message)
        self.partial_body = bytes(partial_body)
        #: total number of ``read`` calls made on the underlying stream,
        #: including the call that raised (and the terminating EOF call for
        #: successful reads is not part of a failed read)
        self.read_calls = read_calls
        #: number of non-empty chunks successfully collected
        self.data_chunks = data_chunks
        self.chunk_size = chunk_size
        self.complete = False
        self.cause = cause
        self.digest = BodyDigest(
            body=self.partial_body,
            complete=False,
            read_calls=read_calls,
            data_chunks=data_chunks,
            chunk_size=chunk_size,
        )

    def diagnostic_message(self) -> str:
        """A stable, human-readable summary suitable for error messages."""
        return (
            "Request body could not be read to completion: "
            f"{self.data_chunks} chunk(s) / {len(self.partial_body)} byte(s) "
            f"recovered across {self.read_calls} underlying read call(s); "
            "the partial body is not a usable request payload."
        )


class BodyReadState:
    """The cached outcome of consuming one request's body stream.

    Exactly one :class:`BodyReadState` exists per request. A complete state
    holds the full :attr:`body`; an incomplete state holds the
    :attr:`error` (and its digest/partial bytes). Subsequent parsing calls
    reuse the state and never touch the underlying stream again.
    """

    __slots__ = ("complete", "body", "error", "read_calls", "data_chunks", "digest")

    def __init__(
        self,
        *,
        complete: bool,
        body: bytes | None,
        error: BodyReadError | None,
        read_calls: int,
        data_chunks: int,
        digest: BodyDigest,
    ) -> None:
        self.complete = complete
        self.body = body
        self.error = error
        self.read_calls = read_calls
        self.data_chunks = data_chunks
        self.digest = digest

    @classmethod
    def completed(
        cls,
        body: bytes,
        *,
        read_calls: int,
        data_chunks: int,
        chunk_size: int,
    ) -> BodyReadState:
        return cls(
            complete=True,
            body=body,
            error=None,
            read_calls=read_calls,
            data_chunks=data_chunks,
            digest=BodyDigest(
                body=body,
                complete=True,
                read_calls=read_calls,
                data_chunks=data_chunks,
                chunk_size=chunk_size,
            ),
        )

    @classmethod
    def interrupted(cls, error: BodyReadError) -> BodyReadState:
        return cls(
            complete=False,
            body=None,
            error=error,
            read_calls=error.read_calls,
            data_chunks=error.data_chunks,
            digest=error.digest,
        )


class _UnsupportedBodyStream(Exception):
    """Internal signal that a stream does not yield binary chunks.

    The cached chunked reader only understands binary streams. When a request
    exposes a non-stream placeholder (e.g. a ``mock.Mock``) the adapter falls
    back to its legacy raw-JSON loader instead of looping forever.
    """


def _ensure_list_of_callables(obj: typing.Any) -> CallableList:
    if obj:
        if isinstance(obj, (list, tuple)):
            validators: CallableList = list(obj)
        elif callable(obj):
            validators = [obj]
        else:
            raise ValueError(f"{obj!r} is not a callable or list of callables.")
    else:
        validators = []
    return validators


class Parser(typing.Generic[Request]):
    """Base parser class that provides high-level implementation for parsing
    a request.

    Descendant classes must provide lower-level implementations for reading
    data from  different locations, e.g. ``load_json``, ``load_querystring``,
    etc.

    :param str location: Default location to use for data
    :param str unknown: A default value to pass for ``unknown`` when calling the
        schema's ``load`` method. Defaults to ``marshmallow.EXCLUDE`` for non-body
        locations and ``marshmallow.RAISE`` for request bodies. Pass ``None`` to use the
        schema's setting instead.
    :param callable error_handler: Custom error handler function.
    """

    #: Default location to check for data
    DEFAULT_LOCATION: str = "json"
    #: Default value to use for 'unknown' on schema load
    #  on a per-location basis
    DEFAULT_UNKNOWN_BY_LOCATION: dict[str, str | None] = {
        "json": None,
        "form": None,
        "json_or_form": None,
        "querystring": ma.EXCLUDE,
        "query": ma.EXCLUDE,
        "headers": ma.EXCLUDE,
        "cookies": ma.EXCLUDE,
        "files": ma.EXCLUDE,
    }
    #: The marshmallow Schema class to use when creating new schemas
    DEFAULT_SCHEMA_CLASS: type[ma.Schema] = ma.Schema
    #: Default status code to return for validation errors
    DEFAULT_VALIDATION_STATUS: int = DEFAULT_VALIDATION_STATUS
    #: Default error message for validation errors
    DEFAULT_VALIDATION_MESSAGE: str = "Invalid value."
    #: field types which should always be treated as if they set `is_multiple=True`
    KNOWN_MULTI_FIELDS: list[type] = [ma.fields.List, ma.fields.Tuple]
    #: set use_args to use a positional argument (rather than a keyword argument)
    #  defaults to True, but will become False in a future major version
    USE_ARGS_POSITIONAL: bool = True

    #: Number of bytes pulled from a request body stream per underlying read
    #: call when using the cached single-consumption body pipeline. Smaller
    #: values spread a body over more, observable read calls.
    BODY_CHUNK_SIZE: int = 8192

    #: Maps location => method name
    __location_map__: dict[str, str | typing.Callable] = {
        "json": "load_json",
        "querystring": "load_querystring",
        "query": "load_querystring",
        "form": "load_form",
        "headers": "load_headers",
        "cookies": "load_cookies",
        "files": "load_files",
        "json_or_form": "load_json_or_form",
    }

    def __init__(
        self,
        location: str | None = None,
        *,
        unknown: str | None = _UNKNOWN_DEFAULT_PARAM,
        error_handler: ErrorHandler | None = None,
        schema_class: type[ma.Schema] | None = None,
    ) -> None:
        self.location = location or self.DEFAULT_LOCATION
        self.error_callback: ErrorHandler | None = _callable_or_raise(error_handler)
        self.schema_class = schema_class or self.DEFAULT_SCHEMA_CLASS
        self.unknown = unknown
        # One cached body-read outcome per request. The weak mapping lets the
        # cache disappear with the request; the id mapping is a fallback for
        # request objects which cannot be weakly referenced (or proxies whose
        # concrete object the key hook resolves to).
        self._body_states: weakref.WeakKeyDictionary[typing.Any, BodyReadState] = (
            weakref.WeakKeyDictionary()
        )
        self._body_states_by_id: dict[tuple[int, int], BodyReadState] = {}

    def _makeproxy(
        self,
        multidict: typing.Any,
        schema: ma.Schema,
        *,
        cls: type[MultiDictProxyT] | type[MultiDictProxy] = MultiDictProxy,
    ) -> MultiDictProxyT | MultiDictProxy:
        """Create a multidict proxy object with options from the current parser"""
        return cls(multidict, schema, known_multi_fields=tuple(self.KNOWN_MULTI_FIELDS))

    def _get_loader(self, location: str) -> typing.Callable:
        """Get the loader function for the given location.

        :raises: ValueError if a given location is invalid.
        """
        valid_locations = set(self.__location_map__.keys())
        if location not in valid_locations:
            raise ValueError(f"Invalid location argument: {location}")

        # Parsing function to call
        # May be a method name (str) or a function
        func = self.__location_map__[location]
        if isinstance(func, str):
            return getattr(self, func)
        return func

    def _load_location_data(
        self, *, schema: ma.Schema, req: Request, location: str
    ) -> typing.Any:
        """Return a dictionary-like object for the location on the given request.

        Needs to have the schema in hand in order to correctly handle loading
        lists from multidict objects and `many=True` schemas.
        """
        loader_func = self._get_loader(location)
        return loader_func(req, schema)

    async def _async_load_location_data(
        self, schema: ma.Schema, req: Request, location: str
    ) -> typing.Any:
        # an async variant of the _load_location_data method
        # the loader function itself may or may not be async
        loader_func = self._get_loader(location)

        data = loader_func(req, schema)

        if inspect.isawaitable(data):
            return await data

        return data

    def _on_validation_error(
        self,
        error: ValidationError,
        req: Request,
        schema: ma.Schema,
        location: str,
        *,
        error_status_code: int | None,
        error_headers: typing.Mapping[str, str] | None,
    ) -> typing.NoReturn:
        # rewrite messages to be namespaced under the location which created
        # them
        # e.g. {"json":{"foo":["Not a valid integer."]}}
        #      instead of
        #      {"foo":["Not a valid integer."]}
        error.messages = {location: error.messages}
        error_handler: ErrorHandler = self.error_callback or self.handle_error
        error_handler(
            error,
            req,
            schema,
            error_status_code=error_status_code,
            error_headers=error_headers,
        )

    async def _async_on_validation_error(
        self,
        error: ValidationError,
        req: Request,
        schema: ma.Schema,
        location: str,
        *,
        error_status_code: int | None,
        error_headers: typing.Mapping[str, str] | None,
    ) -> typing.NoReturn:
        # an async-aware variant of the _on_validation_error method
        error.messages = {location: error.messages}
        error_handler = self.error_callback or self.handle_error
        # an async error handler was registered, await it
        if inspect.iscoroutinefunction(error_handler):
            async_error_handler: AsyncErrorHandler = error_handler
            await async_error_handler(
                error,
                req,
                schema,
                error_status_code=error_status_code,
                error_headers=error_headers,
            )
        # the error handler was synchronous (e.g. Parser.handle_error) so it
        # will raise an error
        else:
            error_handler(
                error,
                req,
                schema,
                error_status_code=error_status_code,
                error_headers=error_headers,
            )

    def _validate_arguments(self, data: typing.Any, validators: CallableList) -> None:
        # although `data` is typically a Mapping, nothing forbids a `schema.load`
        # from returning an arbitrary object subject to validators
        for validator in validators:
            if validator(data) is False:
                msg = self.DEFAULT_VALIDATION_MESSAGE
                raise ValidationError(msg, data=data)

    def _get_schema(self, argmap: ArgMap[Request], req: Request) -> ma.Schema:
        """Return a `marshmallow.Schema` for the given argmap and request.

        :param argmap: Either a `marshmallow.Schema`, `dict`
            of argname -> `marshmallow.fields.Field` pairs, or a callable that returns
            a `marshmallow.Schema` instance.
        :param req: The request object being parsed.
        :rtype: marshmallow.Schema
        """
        if isinstance(argmap, ma.Schema):
            schema: ma.Schema = argmap
        elif isinstance(argmap, type) and issubclass(argmap, ma.Schema):
            schema = argmap()
        elif isinstance(argmap, collections.abc.Mapping):
            argmap_dict = argmap if isinstance(argmap, dict) else dict(argmap)
            schema = self.schema_class.from_dict(argmap_dict)()
        elif callable(argmap):
            argmap_callable: ArgMapCallable[Request] = argmap  # type: ignore[assignment]
            schema = argmap_callable(req)
        else:
            raise TypeError(f"argmap was of unexpected type {type(argmap)}")
        return schema

    def _prepare_for_parse(
        self,
        argmap: ArgMap[Request],
        req: Request | None = None,
        location: str | None = None,
        unknown: str | None = _UNKNOWN_DEFAULT_PARAM,
        validate: ValidateArg = None,
    ) -> tuple[None, Request, str, CallableList, ma.Schema]:
        # validate parse() arguments and handle defaults
        # (shared between sync and async variants)
        req = req if req is not None else self.get_default_request()
        if req is None:
            raise ValueError("Must pass req object")
        location = location or self.location
        validators = _ensure_list_of_callables(validate)
        schema = self._get_schema(argmap, req)
        return (None, req, location, validators, schema)

    def _process_location_data(
        self,
        location_data: typing.Any,
        schema: ma.Schema,
        req: Request,
        location: str,
        unknown: str | None,
        validators: CallableList,
    ) -> typing.Any:
        # after the data has been fetched from a registered location,
        # this is how it is processed
        # (shared between sync and async variants)

        # when the desired location is empty (no data), provide an empty
        # dict as the default so that optional arguments in a location
        # (e.g. optional JSON body) work smoothly
        if location_data is missing:
            location_data = {}

        # precedence order: explicit, instance setting, default per location
        unknown = (
            unknown
            if unknown != _UNKNOWN_DEFAULT_PARAM
            else (
                self.unknown
                if self.unknown != _UNKNOWN_DEFAULT_PARAM
                else self.DEFAULT_UNKNOWN_BY_LOCATION.get(location)
            )
        )
        load_kwargs: dict[str, typing.Any] = {"unknown": unknown} if unknown else {}
        preprocessed_data = self.pre_load(
            location_data, schema=schema, req=req, location=location
        )
        data = schema.load(preprocessed_data, **load_kwargs)
        self._validate_arguments(data, validators)
        return data

    def parse(
        self,
        argmap: ArgMap[Request],
        req: Request | None = None,
        *,
        location: str | None = None,
        unknown: str | None = _UNKNOWN_DEFAULT_PARAM,
        validate: ValidateArg = None,
        error_status_code: int | None = None,
        error_headers: typing.Mapping[str, str] | None = None,
    ) -> typing.Any:
        """Main request parsing method.

        :param argmap: Either a `marshmallow.Schema`, a `dict`
            of argname -> `marshmallow.fields.Field` pairs, or a callable
            which accepts a request and returns a `marshmallow.Schema`.
        :param req: The request object to parse.
        :param str location: Where on the request to load values.
            Can be any of the values in :py:attr:`~__location_map__`. By
            default, that means one of ``('json', 'query', 'querystring',
            'form', 'headers', 'cookies', 'files', 'json_or_form')``.
        :param str unknown: A value to pass for ``unknown`` when calling the
            schema's ``load`` method. Defaults to ``marshmallow.EXCLUDE`` for non-body
            locations and ``marshmallow.RAISE`` for request bodies. Pass ``None`` to use
            the schema's setting instead.
        :param callable validate: Validation function or list of validation functions
            that receives the dictionary of parsed arguments. Validator either returns a
            boolean or raises a :exc:`ValidationError`.
        :param int error_status_code: Status code passed to error handler functions when
            a `ValidationError` is raised.
        :param dict error_headers: Headers passed to error handler functions when a
            a `ValidationError` is raised.

         :return: A dictionary of parsed arguments
        """
        data, req, location, validators, schema = self._prepare_for_parse(
            argmap, req, location, unknown, validate
        )
        try:
            location_data = self._load_location_data(
                schema=schema, req=req, location=location
            )
            data = self._process_location_data(
                location_data, schema, req, location, unknown, validators
            )
        except ma.exceptions.ValidationError as error:
            self._on_validation_error(
                error,
                req,
                schema,
                location,
                error_status_code=error_status_code,
                error_headers=error_headers,
            )
            raise ValueError(
                "_on_validation_error hook did not raise an exception"
            ) from error
        return data

    async def async_parse(
        self,
        argmap: ArgMap[Request],
        req: Request | None = None,
        *,
        location: str | None = None,
        unknown: str | None = _UNKNOWN_DEFAULT_PARAM,
        validate: ValidateArg = None,
        error_status_code: int | None = None,
        error_headers: typing.Mapping[str, str] | None = None,
    ) -> typing.Any:
        """Coroutine variant of `webargs.core.Parser.parse`.

        Receives the same arguments as `webargs.core.Parser.parse`.
        """
        data, req, location, validators, schema = self._prepare_for_parse(
            argmap, req, location, unknown, validate
        )
        try:
            location_data = await self._async_load_location_data(
                schema=schema, req=req, location=location
            )
            data = self._process_location_data(
                location_data, schema, req, location, unknown, validators
            )
        except ma.exceptions.ValidationError as error:
            await self._async_on_validation_error(
                error,
                req,
                schema,
                location,
                error_status_code=error_status_code,
                error_headers=error_headers,
            )
            raise ValueError(
                "_on_validation_error hook did not raise an exception"
            ) from error
        return data

    def get_default_request(self) -> Request | None:
        """Optional override. Provides a hook for frameworks that use thread-local
        request objects.
        """
        return None

    def get_request_from_view_args(
        self,
        view: typing.Callable,
        args: tuple,
        kwargs: typing.Mapping[str, typing.Any],
    ) -> Request | None:
        """Optional override. Returns the request object to be parsed, given a view
        function's args and kwargs.

        Used by the `use_args` and `use_kwargs` to get a request object from a
        view's arguments.

        :param callable view: The view function or method being decorated by
            `use_args` or `use_kwargs`
        :param tuple args: Positional arguments passed to ``view``.
        :param dict kwargs: Keyword arguments passed to ``view``.
        """
        return None

    @staticmethod
    def _update_args_kwargs(
        args: tuple,
        kwargs: dict[str, typing.Any],
        parsed_args: dict[str, typing.Any],
        as_kwargs: bool,
        arg_name: str | None,
    ) -> tuple[tuple, dict[str, typing.Any]]:
        """Update args or kwargs with parsed_args depending on as_kwargs"""
        if as_kwargs:
            # expand parsed_args into kwargs
            kwargs.update(parsed_args)
        else:
            if arg_name:
                # add parsed_args as a specific kwarg
                kwargs[arg_name] = parsed_args
            else:
                # Add parsed_args after other positional arguments
                args += (parsed_args,)
        return args, kwargs

    def use_args(
        self,
        argmap: ArgMap[Request],
        req: Request | None = None,
        *,
        location: str | None = None,
        unknown: str | None = _UNKNOWN_DEFAULT_PARAM,
        as_kwargs: bool = False,
        arg_name: str | None = None,
        validate: ValidateArg = None,
        error_status_code: int | None = None,
        error_headers: typing.Mapping[str, str] | None = None,
    ) -> typing.Callable[..., typing.Callable]:
        """Decorator that injects parsed arguments into a view function or method.

        Example usage with Flask: ::

            @app.route("/echo", methods=["get", "post"])
            @parser.use_args({"name": fields.Str()}, location="querystring")
            def greet(querystring_args):
                return "Hello " + querystring_args["name"]

        :param argmap: Either a `marshmallow.Schema`, a `dict`
            of argname -> `marshmallow.fields.Field` pairs, or a callable
            which accepts a request and returns a `marshmallow.Schema`.
        :param str location: Where on the request to load values.
        :param str unknown: A value to pass for ``unknown`` when calling the
            schema's ``load`` method.
        :param bool as_kwargs: Whether to insert arguments as keyword arguments.
        :param str arg_name: Keyword argument name to use for arguments. Mutually
            exclusive with as_kwargs.
        :param callable validate: Validation function that receives the dictionary
            of parsed arguments. If the function returns ``False``, the parser
            will raise a :exc:`ValidationError`.
        :param int error_status_code: Status code passed to error handler functions when
            a `ValidationError` is raised.
        :param dict error_headers: Headers passed to error handler functions when a
            a `ValidationError` is raised.
        """
        location = location or self.location
        request_obj = req

        # Optimization: If argmap is passed as a dictionary, we only need
        # to generate a Schema once
        if isinstance(argmap, typing.Mapping):
            argmap_dict = argmap if isinstance(argmap, dict) else dict(argmap)
            argmap = self.schema_class.from_dict(argmap_dict)()

        if arg_name is not None and as_kwargs:
            raise ValueError("arg_name and as_kwargs are mutually exclusive")
        if arg_name is None and not self.USE_ARGS_POSITIONAL:
            arg_name = self.get_default_arg_name(location, argmap)

        def decorator(func: typing.Callable) -> typing.Callable:
            req_ = request_obj

            # check at decoration time that a unique name is being used
            # (no arg_name conflicts)
            if arg_name is not None and not as_kwargs:
                existing_arg_names = getattr(func, "__webargs_argnames__", ())
                if arg_name in existing_arg_names:
                    raise ValueError(
                        f"Attempted to pass `arg_name='{arg_name}'` via use_args() but "
                        "that name was already used. If this came from stacked webargs "
                        "decorators, try setting `arg_name` to distinguish usages."
                    )

            if inspect.iscoroutinefunction(func):

                @functools.wraps(func)
                async def wrapper(
                    *args: typing.Any, **kwargs: typing.Any
                ) -> typing.Any:
                    req_obj = req_

                    if not req_obj:
                        req_obj = self.get_request_from_view_args(func, args, kwargs)
                    # NOTE: At this point, argmap may be a Schema, callable, or dict
                    parsed_args = await self.async_parse(
                        argmap,
                        req=req_obj,
                        location=location,
                        unknown=unknown,
                        validate=validate,
                        error_status_code=error_status_code,
                        error_headers=error_headers,
                    )
                    args, kwargs = self._update_args_kwargs(
                        args, kwargs, parsed_args, as_kwargs, arg_name
                    )
                    return await func(*args, **kwargs)

            else:

                @functools.wraps(func)
                def wrapper(*args: typing.Any, **kwargs: typing.Any) -> typing.Any:
                    req_obj = req_

                    if not req_obj:
                        req_obj = self.get_request_from_view_args(func, args, kwargs)
                    # NOTE: At this point, argmap may be a Schema, callable, or dict
                    parsed_args = self.parse(
                        argmap,
                        req=req_obj,
                        location=location,
                        unknown=unknown,
                        validate=validate,
                        error_status_code=error_status_code,
                        error_headers=error_headers,
                    )
                    args, kwargs = self._update_args_kwargs(
                        args, kwargs, parsed_args, as_kwargs, arg_name
                    )
                    return func(*args, **kwargs)

            wrapper.__wrapped__ = func
            _record_arg_name(wrapper, arg_name)
            return wrapper

        return decorator

    def use_kwargs(
        self,
        argmap: ArgMap[Request],
        req: Request | None = None,
        *,
        location: str | None = None,
        unknown: str | None = _UNKNOWN_DEFAULT_PARAM,
        validate: ValidateArg = None,
        error_status_code: int | None = None,
        error_headers: typing.Mapping[str, str] | None = None,
    ) -> typing.Callable[..., typing.Callable]:
        """Decorator that injects parsed arguments into a view function or method
        as keyword arguments.

        This is a shortcut to :meth:`use_args` with ``as_kwargs=True``.

        Example usage with Flask: ::

            @app.route("/echo", methods=["get", "post"])
            @parser.use_kwargs({"name": fields.Str()})
            def greet(name):
                return "Hello " + name

        Receives the same ``args`` and ``kwargs`` as :meth:`use_args`.
        """
        return self.use_args(
            argmap,
            req=req,
            as_kwargs=True,
            location=location,
            unknown=unknown,
            validate=validate,
            error_status_code=error_status_code,
            error_headers=error_headers,
        )

    def get_default_arg_name(self, location: str, schema: ArgMap[Request]) -> str:
        """This method provides the rule by which an argument name is derived for
        :meth:`use_args` if no explicit ``arg_name`` is provided.

        By default, the format used is ``{location}_args``. Users may override this method
        to customize the default argument naming scheme.

        ``schema`` will be the argument map or schema passed to :meth:`use_args` unless a
        dict was used, in which case it will be the schema derived from that dict.
        """
        return f"{location}_args"

    def location_loader(self, name: str) -> typing.Callable[[C], C]:
        """Decorator that registers a function for loading a request location.
        The wrapped function receives a schema and a request.

        The schema will usually not be relevant, but it's important in some
        cases -- most notably in order to correctly load multidict values into
        list fields. Without the schema, there would be no way to know whether
        to simply `.get()` or `.getall()` from a multidict for a given value.

        Example: ::

            from webargs import core

            parser = core.Parser()


            @parser.location_loader("name")
            def load_data(request, schema):
                return request.data

        :param str name: The name of the location to register.
        """

        def decorator(func: C) -> C:
            self.__location_map__[name] = func
            return func

        return decorator

    def error_handler(self, func: ErrorHandlerT) -> ErrorHandlerT:
        """Decorator that registers a custom error handling function. The
        function should receive the raised error, request object,
        `marshmallow.Schema` instance used to parse the request, error status code,
        and headers to use for the error response. Overrides
        the parser's ``handle_error`` method.

        Example: ::

            from webargs import flaskparser

            parser = flaskparser.FlaskParser()


            class CustomError(Exception):
                pass


            @parser.error_handler
            def handle_error(error, req, schema, *, error_status_code, error_headers):
                raise CustomError(error.messages)

        :param callable func: The error callback to register.
        """
        self.error_callback = func
        return func

    def pre_load(
        self,
        location_data: typing.Mapping,
        *,
        schema: ma.Schema,
        req: Request,
        location: str,
    ) -> typing.Mapping:
        """A method of the parser which can transform data after location
        loading is done. By default it does nothing, but users can subclass
        parsers and override this method.
        """
        return location_data

    def _handle_invalid_json_error(
        self,
        error: json.JSONDecodeError | UnicodeDecodeError,
        req: Request,
        *args: typing.Any,
        **kwargs: typing.Any,
    ) -> typing.NoReturn:
        """Internal hook for overriding treatment of JSONDecodeErrors.

        Invoked by default `load_json` implementation.

        External parsers can just implement their own behavior for load_json ,
        so this is not part of the public parser API.
        """
        raise error

    # ------------------------------------------------------------------
    # Single-consumption request body handoff
    #
    # A request body stream can be consumed only once. Adapters that expose a
    # raw binary stream opt into this pipeline via `_get_request_body_stream`
    # (sync) or `_get_async_request_body_stream` (async). The stream is read
    # in fixed chunks exactly once per request; the outcome -- complete cached
    # bytes or an interrupted-read digest -- is stored on the parser and
    # replayed by every later call. Read failures are converted into a normal
    # `ValidationError` carrying the structured digest so the registered error
    # handler (or the framework's default one) receives the diagnostics.
    # ------------------------------------------------------------------

    def _body_cache_key(self, req: Request) -> typing.Any:
        """Return the object used to key the per-request body state cache.

        Defaults to the request itself. Framework parsers whose request is a
        weak-reference-hostile proxy (e.g. Flask's ``request`` LocalProxy)
        override this to resolve the concrete request object.
        """
        return req

    @staticmethod
    def _identity_body_key(key: typing.Any) -> tuple[int, int]:
        # Pair `id` with the type id so a recycled object id cannot collide
        # between two different request classes.
        return (id(key), id(type(key)))

    def get_body_state(self, req: Request) -> BodyReadState | None:
        """Return the cached :class:`BodyReadState` for ``req``, if any.

        This is the observability side of the handoff: callers (error handlers,
        tests, diagnostics) can distinguish a fully available body
        (``state.complete is True`` and ``state.body`` is not None) from an
        interrupted read (``state.complete is False`` and ``state.error``
        carries the digest).
        """
        key = self._body_cache_key(req)
        try:
            state = self._body_states.get(key)
        except TypeError:
            state = None
        if state is not None:
            return state
        return self._body_states_by_id.get(self._identity_body_key(key))

    def _store_body_state(self, req: Request, state: BodyReadState) -> None:
        key = self._body_cache_key(req)
        try:
            self._body_states[key] = state
        except TypeError:
            self._body_states_by_id[self._identity_body_key(key)] = state

    def _get_request_body_stream(self, req: Request) -> typing.Any:
        """Return the request's one-shot binary body stream, or ``None``.

        Parsers whose JSON loader should use the cached chunked body pipeline
        override this to return the framework's raw stream (sync ``read(size)``
        returning ``bytes``). Returning ``None`` keeps the legacy
        :meth:`_raw_load_json` path.
        """
        return None

    async def _get_async_request_body_stream(self, req: Request) -> typing.Any:
        """Async counterpart of :meth:`_get_request_body_stream`.

        The returned stream must provide an awaitable ``read(size)`` returning
        ``bytes`` (e.g. an aiohttp ``StreamReader``).
        """
        return self._get_request_body_stream(req)

    @staticmethod
    def _coerce_chunk(chunk: typing.Any) -> bytes:
        if isinstance(chunk, bytes):
            return chunk
        if isinstance(chunk, bytearray):
            return bytes(chunk)
        if isinstance(chunk, memoryview):
            return chunk.tobytes()
        raise _UnsupportedBodyStream(
            "request body stream yielded a non-binary chunk: "
            f"{type(chunk).__name__!r}"
        )

    def _read_body_stream_sync(self, stream: typing.Any) -> BodyReadState:
        """Consume a binary stream in chunks, counting every underlying read.

        A failure while reading produces an interrupted :class:`BodyReadState`
        carrying the recovered prefix and a digest; the exception from the
        stream is retained as ``error.cause``.
        """
        chunks: list[bytes] = []
        read_calls = 0
        data_chunks = 0
        chunk_size = self.BODY_CHUNK_SIZE
        while True:
            read_calls += 1
            try:
                chunk = stream.read(chunk_size)
            except _UnsupportedBodyStream:
                raise
            except Exception as exc:  # stream interrupted (reset, cancel, ...)
                error = BodyReadError(
                    f"Request body stream read failed: {exc}",
                    partial_body=b"".join(chunks),
                    read_calls=read_calls,
                    data_chunks=data_chunks,
                    chunk_size=chunk_size,
                    cause=exc,
                )
                logger.warning("webargs request body read interrupted: %s", error)
                return BodyReadState.interrupted(error)
            if not chunk:
                break
            data = self._coerce_chunk(chunk)
            if not data:
                # Some streams signal EOF with an empty chunk even when the
                # call returned a non-bytes falsey value; ``b""`` above is the
                # canonical termination and is handled before coercion.
                break
            chunks.append(data)
            data_chunks += 1
        return BodyReadState.completed(
            b"".join(chunks),
            read_calls=read_calls,
            data_chunks=data_chunks,
            chunk_size=chunk_size,
        )

    async def _read_body_stream_async(self, stream: typing.Any) -> BodyReadState:
        """Async counterpart of :meth:`_read_body_stream_sync`."""
        chunks: list[bytes] = []
        read_calls = 0
        data_chunks = 0
        chunk_size = self.BODY_CHUNK_SIZE
        while True:
            read_calls += 1
            try:
                chunk = await stream.read(chunk_size)
            except _UnsupportedBodyStream:
                raise
            except Exception as exc:  # stream interrupted (reset, cancel, ...)
                error = BodyReadError(
                    f"Request body stream read failed: {exc}",
                    partial_body=b"".join(chunks),
                    read_calls=read_calls,
                    data_chunks=data_chunks,
                    chunk_size=chunk_size,
                    cause=exc,
                )
                logger.warning("webargs request body read interrupted: %s", error)
                return BodyReadState.interrupted(error)
            if not chunk:
                break
            data = self._coerce_chunk(chunk)
            chunks.append(data)
            data_chunks += 1
        return BodyReadState.completed(
            b"".join(chunks),
            read_calls=read_calls,
            data_chunks=data_chunks,
            chunk_size=chunk_size,
        )

    def _consume_body_sync(
        self, req: Request, stream: typing.Any | None = None
    ) -> BodyReadState:
        """Return the cached body state, reading the stream only on first use."""
        cached = self.get_body_state(req)
        if cached is not None:
            return cached
        if stream is None:
            stream = self._get_request_body_stream(req)
        state = self._read_body_stream_sync(stream)
        self._store_body_state(req, state)
        return state

    async def _consume_body_async(
        self, req: Request, stream: typing.Any | None = None
    ) -> BodyReadState:
        """Async counterpart of :meth:`_consume_body_sync`."""
        cached = self.get_body_state(req)
        if cached is not None:
            return cached
        if stream is None:
            stream = await self._get_async_request_body_stream(req)
        state = await self._read_body_stream_async(stream)
        self._store_body_state(req, state)
        return state

    def _body_read_validation_error(self, error: BodyReadError) -> ValidationError:
        """Build the webargs validation error handed to the error handler.

        The structured :class:`BodyReadError` (with the partial bytes and
        digest) is attached so custom diagnostics can use it; the message list
        itself carries the bounded summary and is namespaced under the parsed
        location by `_on_validation_error`.
        """
        validation_error = ValidationError([error.diagnostic_message()])
        validation_error.body_read_error = error  # type: ignore[attr-defined]
        validation_error.body_digest = error.digest  # type: ignore[attr-defined]
        validation_error.partial_body = error.partial_body  # type: ignore[attr-defined]
        validation_error.read_calls = error.read_calls  # type: ignore[attr-defined]
        if error.cause is not None:
            validation_error.__cause__ = error.cause
        return validation_error

    def _json_from_body_state(self, state: BodyReadState, req: Request) -> typing.Any:
        """Parse the single cached body snapshot as JSON.

        An interrupted state is routed through the normal validation-error
        handoff instead of being parsed as (partial) JSON. A complete state is
        parsed exactly once per parse call from the cached bytes.
        """
        if state.error is not None:
            raise self._body_read_validation_error(state.error)
        body = state.body if state.body is not None else b""
        try:
            return parse_json(body)
        except json.JSONDecodeError as exc:
            if exc.doc == "":
                return missing
            return self._handle_invalid_json_error(exc, req)

    def _load_json_legacy(self, req: Request) -> typing.Any:
        """The historical JSON loading handoff via :meth:`_raw_load_json`.

        Kept as the fallback for parsers which do not expose a binary stream
        through :meth:`_get_request_body_stream` (and for stream placeholders
        which do not yield binary chunks).
        """
        # NOTE: although this implementation is real/concrete and used by
        # several of the parsers in webargs, it relies on the internal hooks
        # `_handle_invalid_json_error` and `_raw_load_json`
        # these methods are not part of the public API and are used to simplify
        # code sharing amongst the built-in webargs parsers
        try:
            return self._raw_load_json(req)
        except json.JSONDecodeError as exc:
            if exc.doc == "":
                return missing
            return self._handle_invalid_json_error(exc, req)
        except UnicodeDecodeError as exc:
            return self._handle_invalid_json_error(exc, req)

    def load_json(self, req: Request, schema: ma.Schema) -> typing.Any:
        """Load JSON from a request object or return `missing` if no value can
        be found.

        When the parser exposes a one-shot binary body stream via
        :meth:`_get_request_body_stream`, the body is consumed through the
        cached single-consumption pipeline (chunked reads, per-request cache
        and a diagnostic digest on interruption). Otherwise the legacy
        :meth:`_raw_load_json` hook is used unchanged.
        """
        stream = self._get_request_body_stream(req)
        if stream is None:
            return self._load_json_legacy(req)
        try:
            state = self._consume_body_sync(req, stream)
        except _UnsupportedBodyStream:
            return self._load_json_legacy(req)
        return self._json_from_body_state(state, req)

    async def _load_json_async(self, req: Request, schema: ma.Schema) -> typing.Any:
        """Async variant of the cached JSON handoff.

        Async parsers (or parsers with an async stream hook) call this from
        their ``load_json`` coroutine. When no async stream is available it
        falls back to the synchronous :meth:`load_json` (which may itself be a
        coroutine override on the parser).
        """
        stream = await self._get_async_request_body_stream(req)
        if stream is None:
            result = self.load_json(req, schema)
            if inspect.isawaitable(result):
                return await result
            return result
        try:
            state = await self._consume_body_async(req, stream)
        except _UnsupportedBodyStream:
            result = self.load_json(req, schema)
            if inspect.isawaitable(result):
                return await result
            return result
        return self._json_from_body_state(state, req)

    def load_json_or_form(self, req: Request, schema: ma.Schema) -> typing.Any:
        """Load data from a request, accepting either JSON or form-encoded
        data.

        The data will first be loaded as JSON, and, if that fails, it will be
        loaded as a form post.
        """
        data = self.load_json(req, schema)
        if data is not missing:
            return data
        return self.load_form(req, schema)

    # Abstract Methods

    def _raw_load_json(self, req: Request) -> typing.Any:
        """Internal hook method for implementing load_json()

        Get a request body for feeding in to `load_json`, and parse it either
        using core.parse_json() or similar utilities which raise
        JSONDecodeErrors.
        Ensure consistent behavior when encountering decoding errors.

        The default implementation here simply returns `missing`, and the default
        implementation of `load_json` above will pass that value through.
        However, by implementing a "mostly concrete" version of load_json with
        this as a hook for getting data, we consolidate the logic for handling
        those JSONDecodeErrors.
        """
        return missing

    def load_querystring(self, req: Request, schema: ma.Schema) -> typing.Any:
        """Load the query string of a request object or return `missing` if no
        value can be found.
        """
        return missing

    def load_form(self, req: Request, schema: ma.Schema) -> typing.Any:
        """Load the form data of a request object or return `missing` if no
        value can be found.
        """
        return missing

    def load_headers(self, req: Request, schema: ma.Schema) -> typing.Any:
        """Load the headers or return `missing` if no value can be found."""
        return missing

    def load_cookies(self, req: Request, schema: ma.Schema) -> typing.Any:
        """Load the cookies from the request or return `missing` if no value
        can be found.
        """
        return missing

    def load_files(self, req: Request, schema: ma.Schema) -> typing.Any:
        """Load files from the request or return `missing` if no values can be
        found.
        """
        return missing

    def handle_error(
        self,
        error: ValidationError,
        req: Request,
        schema: ma.Schema,
        *,
        error_status_code: int | None,
        error_headers: typing.Mapping[str, str] | None,
    ) -> typing.NoReturn:
        """Called if an error occurs while parsing args. By default, just logs and
        raises ``error``.
        """
        logger.error(error)
        raise error
