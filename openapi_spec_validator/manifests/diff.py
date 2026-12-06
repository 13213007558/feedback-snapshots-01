"""Compare two deployment manifests across service releases."""

from openapi_spec_validator.manifests.datatypes import CandidateChange
from openapi_spec_validator.manifests.datatypes import CandidateStatus
from openapi_spec_validator.manifests.datatypes import ChangeStatus
from openapi_spec_validator.manifests.datatypes import DeploymentDiff
from openapi_spec_validator.manifests.datatypes import DeploymentManifest
from openapi_spec_validator.manifests.datatypes import OperationDiff
from openapi_spec_validator.manifests.datatypes import OperationManifest
from openapi_spec_validator.manifests.datatypes import ServerCandidate


def _index(
    manifest: DeploymentManifest,
) -> dict[tuple[str, str], OperationManifest]:
    return {
        (operation.path, operation.method): operation
        for operation in manifest.operations
    }


def _candidate_change(
    current: ServerCandidate | None,
    previous: ServerCandidate | None,
) -> CandidateChange:
    candidate = current if current is not None else previous
    assert candidate is not None
    status = candidate.status
    if status is CandidateStatus.AMBIGUOUS:
        change_status = ChangeStatus.AMBIGUOUS
    elif status is CandidateStatus.UNENUMERABLE:
        change_status = ChangeStatus.UNENUMERABLE
    elif current is None:
        change_status = ChangeStatus.REMOVED
    elif previous is None:
        change_status = ChangeStatus.ADDED
    elif current.addresses != previous.addresses:
        change_status = ChangeStatus.CHANGED
    else:
        change_status = ChangeStatus.UNCHANGED
    return CandidateChange(
        status=change_status,
        template=candidate.template,
        addresses=candidate.addresses,
        missing_variables=candidate.missing_variables,
        ambiguity_reasons=candidate.ambiguity_reasons,
        location=current.location if current is not None else None,
        previous_location=(
            previous.location if previous is not None else None
        ),
    )


def _diff_operation(
    current: OperationManifest,
    previous: OperationManifest,
) -> OperationDiff:
    current_by_template = {
        candidate.template: candidate for candidate in current.candidates
    }
    previous_by_template = {
        candidate.template: candidate for candidate in previous.candidates
    }
    templates = list(
        dict.fromkeys([*current_by_template, *previous_by_template])
    )
    changes = tuple(
        _candidate_change(
            current_by_template.get(template),
            previous_by_template.get(template),
        )
        for template in templates
    )
    return OperationDiff(
        path=current.path,
        method=current.method,
        operation_id=current.operation_id,
        changes=changes,
    )


def diff_deployment_manifests(
    current: DeploymentManifest,
    previous: DeploymentManifest,
) -> DeploymentDiff:
    """Compute per-operation deployment changes between two releases."""
    current_index = _index(current)
    previous_index = _index(previous)

    current_keys = set(current_index)
    previous_keys = set(previous_index)

    added = tuple(
        current_index[key] for key in current_index if key not in previous_keys
    )
    removed = tuple(
        previous_index[key]
        for key in previous_index
        if key not in current_keys
    )
    shared_keys = sorted(current_keys & previous_keys)
    operation_diffs = tuple(
        _diff_operation(current_index[key], previous_index[key])
        for key in shared_keys
    )
    return DeploymentDiff(
        added_operations=added,
        removed_operations=removed,
        operation_diffs=operation_diffs,
    )
