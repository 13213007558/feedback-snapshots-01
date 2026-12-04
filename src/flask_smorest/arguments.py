"""Arguments parsing"""

import http
import inspect
from collections import abc
from copy import deepcopy
from functools import wraps

import marshmallow as ma

from flask import current_app, request

from webargs.flaskparser import FlaskParser, abort

from .utils import deepupdate


# Marker attribute holding the stacked argument layers registered on a view.
# Each entry describes one ``arguments`` decorator call, in application order
# (outermost decorator first).
_ARGUMENTS_LAYERS_ATTR = "_smorest_arguments_layers"


class ArgumentsMixin:
    """Extend Blueprint to add arguments parsing feature"""

    ARGUMENTS_PARSER = FlaskParser()

    def arguments(
        self,
        schema,
        *,
        location="json",
        content_type=None,
        required=True,
        description=None,
        example=None,
        examples=None,
        **kwargs,
    ):
        """Decorator specifying the schema used to deserialize parameters

        :param type|Schema schema: Marshmallow ``Schema`` class or instance
            used to deserialize and validate the argument.
        :param str location: Location of the argument.
        :param str content_type: Content type of the argument.
            Should only be used in conjunction with ``json``, ``form`` or
            ``files`` location.
            The default value depends on the location and is set in
            ``Blueprint.DEFAULT_LOCATION_CONTENT_TYPE_MAPPING``.
            This is only used for documentation purpose.
        :param bool required: Whether argument is required (default: True).
        :param str description: Argument description.
        :param dict example: Parameter example.
        :param dict examples: Parameter examples.
        :param kwargs: Keyword arguments passed to the webargs
            :meth:`use_args <webargs.core.Parser.use_args>` decorator used
            internally.

        The `required` and `description` only affect `body` arguments
        (OpenAPI 2) or `requestBody` (OpenAPI 3), because the docs expose the
        whole schema. For other locations, the schema is turned into an array
        of parameters and the required/description value of each parameter item
        is taken from the corresponding field in the schema.

        The `example` and `examples` parameters are mutually exclusive and
        should only be used with OpenAPI 3 and when location is ``json``.

        See :doc:`Arguments <arguments>`.
        """
        # At this stage, put schema instance in doc dictionary. Il will be
        # replaced later on by $ref or json.
        parameters = {
            "in": location,
            "required": required,
            "schema": schema,
        }
        if content_type is not None:
            parameters["content_type"] = content_type
        if example is not None:
            parameters["example"] = example
        if examples is not None:
            parameters["examples"] = examples
        if description is not None:
            parameters["description"] = description

        error_status_code = kwargs.get(
            "error_status_code", self.ARGUMENTS_PARSER.DEFAULT_VALIDATION_STATUS
        )

        # Options controlling how parsed values are injected into the view.
        # They belong to webargs ``use_args`` and must not be forwarded to
        # the parser's ``parse`` method.
        injection_kwargs = {}
        for option in ("as_kwargs", "arg_name"):
            if option in kwargs:
                injection_kwargs[option] = kwargs.pop(option)

        def decorator(func):
            # Recover the layers and doc already registered by inner
            # ``arguments`` decorators and reuse their single runtime wrapper,
            # so stacked decorators do not nest several parsing wrappers.
            layers = list(getattr(func, _ARGUMENTS_LAYERS_ATTR, ()))
            layer = {
                "schema": schema,
                "location": location,
                "kwargs": kwargs,
                "injection": injection_kwargs,
            }
            # This decorator wraps the previous ones, so it runs first at
            # request time. Prepend it to keep outer-to-inner application order.
            layers.insert(0, layer)

            wrapped_func = getattr(func, "_smorest_wrapped_view", func)

            def wrapper(*f_args, **f_kwargs):
                return self._run_arguments(
                    layers, wrapped_func, f_args, f_kwargs, sync=True
                )

            async def async_wrapper(*f_args, **f_kwargs):
                return await self._run_arguments(
                    layers, wrapped_func, f_args, f_kwargs, sync=False
                )

            chosen_wrapper = (
                async_wrapper
                if inspect.iscoroutinefunction(wrapped_func)
                else wrapper
            )
            wraps(wrapped_func)(chosen_wrapper)
            setattr(chosen_wrapper, _ARGUMENTS_LAYERS_ATTR, layers)
            setattr(chosen_wrapper, "_smorest_wrapped_view", wrapped_func)

            # Add parameter to parameters list in doc info in function object.
            # The deepcopy avoids modifying the wrapped function doc.
            chosen_wrapper._apidoc = deepcopy(getattr(func, "_apidoc", {}))
            docs = chosen_wrapper._apidoc.setdefault("arguments", {})
            # Inner decorators already appended their parameters. Append this
            # layer to preserve their documentation order.
            docs.setdefault("parameters", []).append(parameters)
            docs.setdefault("responses", {})[error_status_code] = http.HTTPStatus(
                error_status_code
            ).name

            return chosen_wrapper

        return decorator

    def _run_arguments(self, layers, func, f_args, f_kwargs, *, sync):
        """Validate every argument layer before delivering any value.

        Each layer is parsed in turn. Validation errors are collected and keep
        their own location instead of aborting the request on the first invalid
        layer. The view function is only called once every layer has passed, so
        passing one decorator never causes an approved value to be delivered or
        a side effect to be committed when another layer fails.
        """
        if sync:
            return self._sync_run_arguments(layers, func, f_args, f_kwargs)
        return self._async_run_arguments(layers, func, f_args, f_kwargs)

    def _make_error_collector(self, parser, collected_errors, first_failure):
        def collect_error(error, req, schema, *, error_status_code, error_headers):
            # ``_on_validation_error`` already namespaced the messages under the
            # layer location. Merge them so each error keeps its own location.
            deepupdate(collected_errors, error.messages)
            # Keep the status of the first failing layer, matching the previous
            # short-circuit behaviour when several layers set different codes.
            if first_failure["status_code"] is None:
                first_failure["status_code"] = (
                    error_status_code or parser.DEFAULT_VALIDATION_STATUS
                )
                first_failure["headers"] = error_headers
            # Re-raise so this layer stops without delivering a half-validated
            # value. The caller swallows the error and keeps parsing the rest.
            raise error

        return collect_error

    def _parse_layer(self, parser, layer, collected_errors, first_failure):
        """Parse one layer, returning its value or ``None`` on validation error"""
        collect_error = self._make_error_collector(
            parser, collected_errors, first_failure
        )
        previous_callback = parser.error_callback
        parser.error_callback = collect_error
        try:
            return parser.parse(
                layer["schema"],
                request,
                location=layer["location"],
                **layer["kwargs"],
            )
        except ma.ValidationError:
            return None
        finally:
            parser.error_callback = previous_callback

    async def _async_parse_layer(
        self, parser, layer, collected_errors, first_failure
    ):
        collect_error = self._make_error_collector(
            parser, collected_errors, first_failure
        )
        previous_callback = parser.error_callback
        parser.error_callback = collect_error
        try:
            return await parser.async_parse(
                layer["schema"],
                request,
                location=layer["location"],
                **layer["kwargs"],
            )
        except ma.ValidationError:
            return None
        finally:
            parser.error_callback = previous_callback

    def _sync_run_arguments(self, layers, func, f_args, f_kwargs):
        parser = self.ARGUMENTS_PARSER
        collected_errors = {}
        first_failure = {"status_code": None, "headers": None}
        parsed_layers = []

        for layer in layers:
            parsed = self._parse_layer(
                parser, layer, collected_errors, first_failure
            )
            if not collected_errors:
                parsed_layers.append((layer, parsed))

        if collected_errors:
            abort(
                first_failure["status_code"] or parser.DEFAULT_VALIDATION_STATUS,
                messages=collected_errors,
                headers=first_failure["headers"],
            )

        args, kwargs = self._inject_arguments(parsed_layers, f_args, f_kwargs)
        return current_app.ensure_sync(func)(*args, **kwargs)

    async def _async_run_arguments(self, layers, func, f_args, f_kwargs):
        parser = self.ARGUMENTS_PARSER
        collected_errors = {}
        first_failure = {"status_code": None, "headers": None}
        parsed_layers = []

        for layer in layers:
            parsed = await self._async_parse_layer(
                parser, layer, collected_errors, first_failure
            )
            if not collected_errors:
                parsed_layers.append((layer, parsed))

        if collected_errors:
            abort(
                first_failure["status_code"] or parser.DEFAULT_VALIDATION_STATUS,
                messages=collected_errors,
                headers=first_failure["headers"],
            )

        args, kwargs = self._inject_arguments(parsed_layers, f_args, f_kwargs)
        return await current_app.ensure_sync(func)(*args, **kwargs)

    def _inject_arguments(self, parsed_layers, f_args, f_kwargs):
        """Build the view call args from the values approved by every layer"""
        args = list(f_args)
        kwargs = dict(f_kwargs)
        for layer, parsed in parsed_layers:
            injection = layer["injection"]
            is_path_layer = layer["location"] in ("path", "view_args")
            if injection.get("as_kwargs"):
                # Parsed values replace the raw Flask view kwargs.
                kwargs.update(parsed)
            else:
                arg_name = injection.get("arg_name")
                if arg_name is not None:
                    kwargs[arg_name] = parsed
                else:
                    args.append(parsed)
                # A positional/arg_name dict does not consume the Flask view
                # kwargs. Remove the path fields so they are not passed twice.
                if is_path_layer:
                    for field_name in self._schema_field_names(layer["schema"]):
                        kwargs.pop(field_name, None)
        return args, kwargs

    @staticmethod
    def _schema_field_names(schema):
        """Return the load input field names of a schema class or instance"""
        schema_instance = schema() if isinstance(schema, type) else schema
        return tuple(schema_instance.fields.keys())

    def _prepare_arguments_doc(self, doc, doc_info, *, api, spec, **kwargs):
        # This callback should run first as it overrides existing parameters
        # in doc. Following callbacks should append to parameters list.
        operation = doc_info.get("arguments")
        if operation:
            parameters = [
                p for p in operation["parameters"] if isinstance(p, abc.Mapping)
            ]
            # OAS 2
            if spec.openapi_version.major < 3:
                for param in parameters:
                    if param["in"] in (self.DEFAULT_LOCATION_CONTENT_TYPE_MAPPING):
                        content_type = (
                            param.pop("content_type", None)
                            or self.DEFAULT_LOCATION_CONTENT_TYPE_MAPPING[param["in"]]
                        )
                        if content_type != api.DEFAULT_REQUEST_BODY_CONTENT_TYPE:
                            operation["consumes"] = [
                                content_type,
                            ]
                        # body and formData are mutually exclusive
                        break
            # OAS 3
            else:
                for param in parameters:
                    if param["in"] in (self.DEFAULT_LOCATION_CONTENT_TYPE_MAPPING):
                        request_body = {
                            x: param[x]
                            for x in ("description", "required")
                            if x in param
                        }
                        fields = {
                            x: param.pop(x)
                            for x in ("schema", "example", "examples")
                            if x in param
                        }
                        content_type = (
                            param.pop("content_type", None)
                            or self.DEFAULT_LOCATION_CONTENT_TYPE_MAPPING[param["in"]]
                        )
                        request_body["content"] = {content_type: fields}
                        operation["requestBody"] = request_body
                        # There can be only one requestBody
                        operation["parameters"].remove(param)
                        if not operation["parameters"]:
                            del operation["parameters"]
                        break
            doc = deepupdate(doc, operation)
        return doc
