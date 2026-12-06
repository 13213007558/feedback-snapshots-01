"""Shortcuts for building and comparing deployment manifests."""

from jsonschema_path.paths import SchemaPath
from jsonschema_path.typing import Schema

from openapi_spec_validator.manifests.builders import DeploymentManifestBuilder
from openapi_spec_validator.manifests.datatypes import DeploymentDiff
from openapi_spec_validator.manifests.datatypes import DeploymentManifest
from openapi_spec_validator.manifests.diff import diff_deployment_manifests
from openapi_spec_validator.settings import OpenAPISpecValidatorSettings


def build_deployment_manifest(
    spec: Schema | SchemaPath,
    base_uri: str = "",
) -> DeploymentManifest:
    """Resolve the effective deployment addresses of every operation."""
    if isinstance(spec, SchemaPath):
        schema_path = spec
    else:
        settings = OpenAPISpecValidatorSettings()
        schema_path = SchemaPath.from_dict(
            spec,
            base_uri=base_uri,
            resolved_cache_maxsize=settings.resolved_cache_maxsize,
        )
    return DeploymentManifestBuilder(schema_path).build()


def compare_deployment_manifests(
    current: Schema | SchemaPath | DeploymentManifest,
    previous: Schema | SchemaPath | DeploymentManifest,
    current_base_uri: str = "",
    previous_base_uri: str = "",
) -> DeploymentDiff:
    """Compare the deployment manifests of two service releases."""
    current_manifest = _coerce_manifest(current, current_base_uri)
    previous_manifest = _coerce_manifest(previous, previous_base_uri)
    return diff_deployment_manifests(current_manifest, previous_manifest)


def _coerce_manifest(
    value: Schema | SchemaPath | DeploymentManifest,
    base_uri: str,
) -> DeploymentManifest:
    if isinstance(value, DeploymentManifest):
        return value
    return build_deployment_manifest(value, base_uri=base_uri)
