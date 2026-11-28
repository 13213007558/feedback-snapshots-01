"""CLI implementation for creating and inspecting formal approvals."""
import json
import sys
from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from typing import Tuple

from .core import approval as approval_module
from .core import baseline
from .core.potential_secret import PotentialSecret
from .core.secrets_collection import SecretsCollection


def handle_approvals_action(args: Any) -> int:
    try:
        result = create_approval(
            args.baseline_filename,
            finding=args.finding,
            approval_id=args.approval_id,
            expires_at=args.expires_at,
            approved_by=args.approved_by,
            reason=args.reason,
            key_file=args.key_file,
        )
    except approval_module.ApprovalError as e:
        print(f'error: {e}', file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f'Approval {result["approval_id"]} written to {args.baseline_filename}')
        print(f'Expires at: {result["expires_at"]}')
        print_summary(result['summary'])

    return 0


def _approved_entries(
    collection: SecretsCollection,
) -> List[Tuple[str, PotentialSecret]]:
    return [
        (filename, secret)
        for filename, secret in collection
    ]


def create_approval(
    baseline_filename: str,
    *,
    finding: Optional[int],
    approval_id: Optional[str],
    expires_at: Any,
    approved_by: str,
    reason: str,
    key_file: Optional[str] = None,
) -> Dict[str, Any]:
    key = approval_module.load_key(key_file)
    if key is None:
        raise approval_module.ApprovalError(
            'No approval signing key configured. Set DETECT_SECRETS_APPROVAL_KEY, '
            'DETECT_SECRETS_APPROVAL_KEY_FILE, or pass --key-file.',
        )

    raw = baseline.load_from_file(baseline_filename)
    collection = baseline.load(raw, filename=baseline_filename)
    entries = _approved_entries(collection)
    if not entries:
        raise approval_module.ApprovalError('The baseline contains no findings to approve.')

    if approval_id:
        matched = [
            item for item in entries
            if any(
                approval.id == approval_id
                and approval.identity == approval_module.identity(item[1])
                for approval in collection.approvals
            )
        ]
        if not matched:
            raise approval_module.ApprovalError(
                f'No current finding matches approval id {approval_id}.',
            )
        filename, secret = matched[0]
    else:
        if finding is None or finding < 1 or finding > len(entries):
            raise approval_module.ApprovalError(
                f'--finding must be between 1 and {len(entries)}.',
            )
        filename, secret = entries[finding - 1]

    approval = approval_module.Approval.create(
        secret,
        expires_at=expires_at,
        approved_by=approved_by,
        reason=reason,
        key=key,
    )

    # Replace any prior approval with the same identity; the newest decision
    # is the authoritative one.
    identity = approval_module.identity(secret)
    collection.approvals = [
        item for item in collection.approvals if item.identity != identity
    ]
    collection.approvals.append(approval)
    collection.approvals.sort(key=lambda item: item.id)

    baseline.save_to_file(collection, filename=baseline_filename)

    # Include the newly written file when computing the summary, so the
    # decision list reflects the exact state that was just persisted.
    summary = baseline.decision_summary(baseline.load(
        baseline.load_from_file(baseline_filename),
        filename=baseline_filename,
    ))
    return {
        'approval_id': approval.id,
        'filename': approval_module.convert_local_os_path(filename),
        'hashed_secret': secret.secret_hash,
        'type': secret.type,
        'expires_at': approval.data['expires_at'],
        'approved_by': approved_by,
        'reason': reason,
        'summary': summary,
    }


def print_summary(summary: Dict[str, Any]) -> None:
    print(f'Evaluated at: {summary.get("evaluated_at")}')
    print(f'Summary digest: {summary.get("summary_digest")}')
    counts = summary.get('counts', {})
    for status in sorted(counts):
        print(f'  {status}: {counts[status]}')
