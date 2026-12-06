from pathlib import PurePath

import pytest
from jsonschema_path import SchemaPath

from openapi_spec_validator import OpenAPIV30SpecValidator
from openapi_spec_validator import OpenAPIV31SpecValidator
from openapi_spec_validator import build_deployment_manifest
from openapi_spec_validator import compare_deployment_manifests
from openapi_spec_validator.manifests import CandidateStatus
from openapi_spec_validator.manifests import ChangeStatus
from openapi_spec_validator.manifests import DeclarationLevel
from openapi_spec_validator.manifests.datatypes import DeploymentManifest
from openapi_spec_validator.validation.exceptions import OpenAPIValidationError

MANIFESTS_DIRECTORY = "data/v3.0/manifests"


def _spec_path(relative_path: str) -> SchemaPath:
    spec_file = f"{MANIFESTS_DIRECTORY}/{relative_path}"
    full_path = PurePath(
        PurePath(__file__).parent.parent,
        spec_file,
    )
    return SchemaPath.from_file_path(str(full_path))


def _manifest(relative_path: str) -> DeploymentManifest:
    return build_deployment_manifest(_spec_path(relative_path))


def _operation(manifest: DeploymentManifest, path: str, method: str):
    matches = [
        operation
        for operation in manifest.operations
        if operation.path == path and operation.method == method
    ]
    assert len(matches) == 1
    return matches[0]


def _candidate(operation, template: str):
    matches = [
        candidate
        for candidate in operation.candidates
        if candidate.template == template
    ]
    assert len(matches) == 1
    return matches[0]


class TestOverrideChange:
    DIRECTORY = "override-change"

    @pytest.mark.parametrize("version", ["v1", "v2"])
    def test_manifest_lists_effective_operations_and_addresses(self, version):
        manifest = _manifest(f"{self.DIRECTORY}/{version}/openapi.yaml")

        assert manifest.operation_keys() == (
            ("/things", "GET"),
            ("/things", "POST"),
        )

        get_operation = _operation(manifest, "/things", "GET")
        assert get_operation.operation_id == "listThings"
        assert get_operation.effective_level is DeclarationLevel.PATH
        get_candidate = _candidate(
            get_operation, "https://path.v1.example.com/api"
        )
        assert get_candidate.status is CandidateStatus.KNOWN
        assert get_candidate.addresses == ("https://path.v1.example.com/api",)

        post_operation = _operation(manifest, "/things", "POST")
        assert post_operation.operation_id == "createThing"
        assert post_operation.effective_level is DeclarationLevel.OPERATION
        post_candidate = _candidate(
            post_operation, "https://op.v1.example.com/things"
        )
        assert post_candidate.status is CandidateStatus.KNOWN
        assert post_candidate.addresses == (
            "https://op.v1.example.com/things",
        )

    @pytest.mark.parametrize("version", ["v1", "v2"])
    def test_referenced_path_brings_its_own_declared_servers(self, version):
        manifest = _manifest(f"{self.DIRECTORY}/{version}/openapi.yaml")

        get_operation = _operation(manifest, "/things", "GET")
        location = get_operation.candidates[0].location
        assert location.level is DeclarationLevel.PATH
        assert location.source_uri.endswith("paths.yaml")
        assert location.json_pointer == "/paths/~1things/servers/0"
        assert location.ref == "paths.yaml"

    @pytest.mark.parametrize("version", ["v1", "v2"])
    def test_root_change_is_shadowed_by_overrides(self, version):
        manifest = _manifest(f"{self.DIRECTORY}/{version}/openapi.yaml")

        all_templates = {
            candidate.template
            for operation in manifest.operations
            for candidate in operation.candidates
        }
        assert not any(
            template.startswith("https://root.") for template in all_templates
        )

    def test_diff_reports_no_confirmed_change(self):
        current = _manifest(f"{self.DIRECTORY}/v2/openapi.yaml")
        previous = _manifest(f"{self.DIRECTORY}/v1/openapi.yaml")

        diff = compare_deployment_manifests(current, previous)

        assert diff.added_operations == ()
        assert diff.removed_operations == ()
        assert len(diff.operation_diffs) == 2
        for operation_diff in diff.operation_diffs:
            assert [change.status for change in operation_diff.changes] == [
                ChangeStatus.UNCHANGED
            ]

    @pytest.mark.parametrize("version", ["v1", "v2"])
    def test_normal_validation_still_succeeds(self, version):
        schema_path = _spec_path(f"{self.DIRECTORY}/{version}/openapi.yaml")

        OpenAPIV30SpecValidator(
            schema_path,
            base_uri=schema_path.base_uri,
        ).validate()
        OpenAPIV30SpecValidator(
            schema_path.read_value(),
            base_uri=schema_path.base_uri,
        ).validate()


class TestLocalVariable:
    DIRECTORY = "local-variable"

    @pytest.mark.parametrize(
        ("version", "expected_address"),
        [
            ("v1", "https://us-east.example.com/api"),
            ("v2", "https://eu-west.example.com/api"),
        ],
    )
    def test_local_default_is_expanded_to_known_address(
        self, version, expected_address
    ):
        manifest = _manifest(f"{self.DIRECTORY}/{version}/openapi.yaml")

        assert manifest.operation_keys() == (("/regions", "GET"),)
        operation = _operation(manifest, "/regions", "GET")
        assert operation.operation_id == "listRegions"
        assert operation.effective_level is DeclarationLevel.PATH
        candidate = _candidate(operation, "https://{region}.example.com/api")
        assert candidate.status is CandidateStatus.KNOWN
        assert candidate.addresses == (expected_address,)
        assert candidate.location.source_uri.endswith("paths.yaml")
        assert candidate.missing_variables == ()

    def test_diff_reports_changed_known_address(self):
        current = _manifest(f"{self.DIRECTORY}/v2/openapi.yaml")
        previous = _manifest(f"{self.DIRECTORY}/v1/openapi.yaml")

        diff = compare_deployment_manifests(current, previous)

        assert len(diff.operation_diffs) == 1
        operation_diff = diff.operation_diffs[0]
        assert operation_diff.path == "/regions"
        assert operation_diff.method == "GET"
        assert len(operation_diff.changes) == 1
        change = operation_diff.changes[0]
        assert change.status is ChangeStatus.CHANGED
        assert change.template == "https://{region}.example.com/api"
        assert change.addresses == ("https://eu-west.example.com/api",)
        assert change.location is not None
        assert change.previous_location is not None
        assert change.location.source_uri.endswith("paths.yaml")

    @pytest.mark.parametrize("version", ["v1", "v2"])
    def test_normal_validation_still_succeeds(self, version):
        schema_path = _spec_path(f"{self.DIRECTORY}/{version}/openapi.yaml")
        OpenAPIV30SpecValidator(
            schema_path,
            base_uri=schema_path.base_uri,
        ).validate()


class TestMissingVariable:
    DIRECTORY = "missing-variable"

    def test_missing_variable_is_not_a_confirmed_address(self):
        manifest = _manifest(f"{self.DIRECTORY}/openapi.yaml")

        operation = _operation(manifest, "/tenants", "GET")
        unenumerable = _candidate(
            operation, "https://{tenant}.example.com/api"
        )
        assert unenumerable.status is CandidateStatus.UNENUMERABLE
        assert unenumerable.addresses == ()
        assert unenumerable.missing_variables == ("tenant",)

        known = _candidate(operation, "https://stable.example.com/api")
        assert known.status is CandidateStatus.KNOWN
        assert known.addresses == ("https://stable.example.com/api",)

    def test_diff_keeps_missing_variable_unenumerable(self):
        manifest = _manifest(f"{self.DIRECTORY}/openapi.yaml")

        diff = compare_deployment_manifests(manifest, manifest)
        operation_diff = next(
            item for item in diff.operation_diffs if item.path == "/tenants"
        )
        by_template = {
            change.template: change for change in operation_diff.changes
        }
        assert (
            by_template["https://{tenant}.example.com/api"].status
            is ChangeStatus.UNENUMERABLE
        )
        assert (
            by_template["https://stable.example.com/api"].status
            is ChangeStatus.UNCHANGED
        )

    def test_normal_validation_still_succeeds(self):
        schema_path = _spec_path(f"{self.DIRECTORY}/openapi.yaml")
        OpenAPIV30SpecValidator(
            schema_path,
            base_uri=schema_path.base_uri,
        ).validate()


class TestAmbiguousOverride:
    DIRECTORY = "ambiguous-override"

    def test_sibling_servers_next_to_ref_are_ambiguous(self):
        manifest = _manifest(f"{self.DIRECTORY}/openapi.yaml")

        operation = _operation(manifest, "/things", "GET")
        candidate = operation.candidates[0]
        assert candidate.status is CandidateStatus.AMBIGUOUS
        assert candidate.addresses == ()
        assert candidate.ambiguity_reasons
        assert candidate.location.source_uri.endswith("paths.yaml")

    def test_v30_accepts_but_v31_rejects_sibling_servers(self):
        v30_path = _spec_path(f"{self.DIRECTORY}/openapi.yaml")
        v31_full_path = PurePath(
            PurePath(__file__).parent.parent,
            "data/v3.1/manifests",
            self.DIRECTORY,
            "openapi.yaml",
        )
        v31_path = SchemaPath.from_file_path(str(v31_full_path))

        OpenAPIV30SpecValidator(
            v30_path,
            base_uri=v30_path.base_uri,
        ).validate()

        with pytest.raises(OpenAPIValidationError):
            OpenAPIV31SpecValidator(
                v31_path,
                base_uri=v31_path.base_uri,
            ).validate()


def test_operation_added_and_removed_are_detected():
    previous = _manifest("override-change/v1/openapi.yaml")
    current = _manifest("local-variable/v1/openapi.yaml")

    diff = compare_deployment_manifests(current, previous)

    assert [(op.path, op.method) for op in diff.added_operations] == [
        ("/regions", "GET")
    ]
    assert [(op.path, op.method) for op in diff.removed_operations] == [
        ("/things", "GET"),
        ("/things", "POST"),
    ]
    assert diff.operation_diffs == ()


def test_compare_accepts_raw_specs_and_schema_paths():
    current_path = _spec_path("local-variable/v2/openapi.yaml")
    previous_path = _spec_path("local-variable/v1/openapi.yaml")

    from_paths = compare_deployment_manifests(current_path, previous_path)
    from_dicts = compare_deployment_manifests(
        current_path.read_value(),
        previous_path.read_value(),
        current_base_uri=current_path.base_uri,
        previous_base_uri=previous_path.base_uri,
    )

    for diff in (from_paths, from_dicts):
        assert len(diff.operation_diffs) == 1
        change = diff.operation_diffs[0].changes[0]
        assert change.status is ChangeStatus.CHANGED
        assert change.addresses == ("https://eu-west.example.com/api",)


def test_manifest_from_plain_dict_without_servers_is_empty():
    spec = {
        "openapi": "3.0.0",
        "info": {"title": "t", "version": "1.0.0"},
        "paths": {
            "/ping": {
                "get": {
                    "responses": {"200": {"description": "ok"}},
                },
            },
        },
    }

    manifest = build_deployment_manifest(spec)

    assert manifest.operation_keys() == (("/ping", "GET"),)
    operation = _operation(manifest, "/ping", "GET")
    assert operation.effective_level is DeclarationLevel.ROOT
    assert operation.candidates == ()


def test_ambiguous_internal_ref_emits_no_confirmed_address():
    spec = {
        "openapi": "3.0.0",
        "info": {"title": "t", "version": "1.0.0"},
        "servers": [{"url": "https://root.example.com"}],
        "paths": {
            "/x": {
                "$ref": "#/components/pathItems/X",
                "get": {
                    "operationId": "sibling",
                    "servers": [
                        {"url": "https://sibling.example.com"},
                    ],
                },
            }
        },
        "components": {
            "pathItems": {
                "X": {
                    "servers": [
                        {"url": "https://referenced.example.com"},
                    ],
                    "get": {
                        "responses": {"200": {"description": "ok"}},
                    },
                }
            }
        },
    }

    manifest = build_deployment_manifest(spec)
    operation = _operation(manifest, "/x", "GET")

    assert operation.candidates
    for candidate in operation.candidates:
        assert candidate.status is CandidateStatus.AMBIGUOUS
        assert candidate.addresses == ()
        assert candidate.ambiguity_reasons
