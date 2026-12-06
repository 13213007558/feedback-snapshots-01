from typing import Any
from typing import Mapping
from typing import Optional
from typing import Tuple

from jsonschema_path import SchemaPath
from openapi_spec_validator.validation.types import SpecValidatorType

from openapi_core.casting.schemas.factories import SchemaCastersFactory
from openapi_core.deserializing.media_types.datatypes import (
    MediaTypeDeserializersDict,
)
from openapi_core.deserializing.media_types.factories import (
    MediaTypeDeserializersFactory,
)
from openapi_core.deserializing.styles.factories import (
    StyleDeserializersFactory,
)
from openapi_core.templating.paths.types import PathFinderType
from openapi_core.unmarshalling.schemas.datatypes import (
    FormatUnmarshallersDict,
)
from openapi_core.unmarshalling.schemas.factories import (
    SchemaUnmarshallersFactory,
)
from openapi_core.validation.schemas.datatypes import FormatValidatorsDict
from openapi_core.validation.schemas.datatypes import SchemaBranchSelection
from openapi_core.validation.schemas.exceptions import InvalidSchemaValue
from openapi_core.validation.schemas.factories import SchemaValidatorsFactory
from openapi_core.validation.validators import BaseValidator


class BaseUnmarshaller(BaseValidator):
    schema_unmarshallers_factory: SchemaUnmarshallersFactory = NotImplemented

    # Latest branch selection produced while unmarshalling a unit of
    # work (a body, parameter or header). The concrete request/response
    # unmarshallers move this into their ``RequestUnmarshalResult`` /
    # ``ResponseUnmarshalResult`` and reset it afterwards.
    branch_selection: Optional[SchemaBranchSelection] = None

    def _record_branch(
        self, selection: Optional[SchemaBranchSelection]
    ) -> None:
        if selection is not None:
            self.branch_selection = selection

    def _reset_branch(self) -> None:
        self.branch_selection = None

    def __init__(
        self,
        spec: SchemaPath,
        base_url: Optional[str] = None,
        style_deserializers_factory: Optional[
            StyleDeserializersFactory
        ] = None,
        media_type_deserializers_factory: Optional[
            MediaTypeDeserializersFactory
        ] = None,
        schema_casters_factory: Optional[SchemaCastersFactory] = None,
        schema_validators_factory: Optional[SchemaValidatorsFactory] = None,
        path_finder_cls: Optional[PathFinderType] = None,
        spec_validator_cls: Optional[SpecValidatorType] = None,
        format_validators: Optional[FormatValidatorsDict] = None,
        extra_format_validators: Optional[FormatValidatorsDict] = None,
        extra_media_type_deserializers: Optional[
            MediaTypeDeserializersDict
        ] = None,
        forbid_unspecified_additional_properties: bool = False,
        enforce_properties_required: bool = False,
        schema_unmarshallers_factory: Optional[
            SchemaUnmarshallersFactory
        ] = None,
        format_unmarshallers: Optional[FormatUnmarshallersDict] = None,
        extra_format_unmarshallers: Optional[FormatUnmarshallersDict] = None,
    ):
        if schema_validators_factory is None and schema_unmarshallers_factory:
            schema_validators_factory = (
                schema_unmarshallers_factory.schema_validators_factory
            )
        BaseValidator.__init__(
            self,
            spec,
            base_url=base_url,
            style_deserializers_factory=style_deserializers_factory,
            media_type_deserializers_factory=media_type_deserializers_factory,
            schema_casters_factory=schema_casters_factory,
            schema_validators_factory=schema_validators_factory,
            path_finder_cls=path_finder_cls,
            spec_validator_cls=spec_validator_cls,
            format_validators=format_validators,
            extra_format_validators=extra_format_validators,
            extra_media_type_deserializers=extra_media_type_deserializers,
            forbid_unspecified_additional_properties=forbid_unspecified_additional_properties,
            enforce_properties_required=enforce_properties_required,
        )
        self.schema_unmarshallers_factory = (
            schema_unmarshallers_factory or self.schema_unmarshallers_factory
        )
        if self.schema_unmarshallers_factory is NotImplemented:
            raise NotImplementedError(
                "schema_unmarshallers_factory is not assigned"
            )
        self.format_unmarshallers = format_unmarshallers
        self.extra_format_unmarshallers = extra_format_unmarshallers

    def _unmarshal_schema(self, schema: SchemaPath, value: Any) -> Any:
        unmarshaller = self.schema_unmarshallers_factory.create(
            self.spec,
            schema,
            format_validators=self.format_validators,
            extra_format_validators=self.extra_format_validators,
            forbid_unspecified_additional_properties=self.forbid_unspecified_additional_properties,
            enforce_properties_required=self.enforce_properties_required,
            format_unmarshallers=self.format_unmarshallers,
            extra_format_unmarshallers=self.extra_format_unmarshallers,
        )
        return unmarshaller.unmarshal(value)

    def _unmarshal_validated_schema(
        self, schema: SchemaPath, value: Any
    ) -> Any:
        unmarshaller = self.schema_unmarshallers_factory.create(
            self.spec,
            schema,
            format_validators=self.format_validators,
            extra_format_validators=self.extra_format_validators,
            forbid_unspecified_additional_properties=self.forbid_unspecified_additional_properties,
            enforce_properties_required=self.enforce_properties_required,
            format_unmarshallers=self.format_unmarshallers,
            extra_format_unmarshallers=self.extra_format_unmarshallers,
        )
        state = unmarshaller.schema_validator.validate_state(value)
        return unmarshaller.unmarshal_state(state)

    def _unmarshal_validated_schema_with_branch(
        self, schema: SchemaPath, value: Any
    ) -> tuple[Any, Optional[SchemaBranchSelection]]:
        """Unmarshal and keep the schema branch along with the object."""
        from openapi_core.unmarshalling.schemas.exceptions import (
            FormatConversionError,
        )

        unmarshaller = self.schema_unmarshallers_factory.create(
            self.spec,
            schema,
            format_validators=self.format_validators,
            extra_format_validators=self.extra_format_validators,
            forbid_unspecified_additional_properties=self.forbid_unspecified_additional_properties,
            enforce_properties_required=self.enforce_properties_required,
            format_unmarshallers=self.format_unmarshallers,
            extra_format_unmarshallers=self.extra_format_unmarshallers,
        )
        # Mark the entry schema so a selected branch's format failure
        # is surfaced instead of silently returning the raw value.
        unmarshaller._selected_branch_mode = True
        try:
            state = unmarshaller.schema_validator.validate_state(value)
        except InvalidSchemaValue as exc:
            selection = (
                unmarshaller.schema_validator.get_branch_selection_unchecked(
                    value
                )
            )
            if selection is not None:
                exc.branch = selection
            raise
        selection = unmarshaller.schema_validator.get_branch_selection(value)
        try:
            result = unmarshaller.unmarshal_state(state)
        except FormatConversionError as exc:
            if selection is None:
                raise
            failed = selection.with_conversion_error(
                exc.original_exception,
                converter=exc.converter,
                error_path=exc.path,
            )
            exc.branch = failed
            self._record_branch(failed)
            raise
        if selection is not None:
            selection = selection.with_object(result)
        return result, selection

    def _get_param_or_header_and_schema(
        self,
        param_or_header: SchemaPath,
        location: Mapping[str, Any],
        name: Optional[str] = None,
    ) -> Tuple[Any, Optional[SchemaPath]]:
        casted, schema = self._get_param_or_header_value_and_schema(
            param_or_header, location, name=name
        )
        if schema is None:
            return casted, None
        unmarshalled, branch = self._unmarshal_validated_schema_with_branch(
            schema, casted
        )
        self._record_branch(branch)
        return unmarshalled, schema

    def _get_content_and_schema(
        self, raw: Any, content: SchemaPath, mimetype: Optional[str] = None
    ) -> Tuple[Any, Optional[SchemaPath]]:
        casted, schema = self._get_content_schema_value_and_schema(
            raw, content, mimetype
        )
        if schema is None:
            return casted, None
        unmarshalled, branch = self._unmarshal_validated_schema_with_branch(
            schema, casted
        )
        self._record_branch(branch)
        return unmarshalled, schema
