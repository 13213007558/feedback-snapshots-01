import argparse
from typing import cast

from .. import approval
from .common import valid_path


def add_approval_action(parent: argparse._SubParsersAction) -> argparse.ArgumentParser:
    parser = parent.add_parser(
        'approvals',
        help='Create time-bounded approvals for findings in a baseline.',
        description=(
            'Creates a signed, expiring decision for a specific finding. '
            'Approvals are scoped to the exact filename, secret hash, and type. '
            'Inline allowlist comments are not approvals.'
        ),
    )

    parser.add_argument(
        'baseline_filename',
        type=valid_path,
        help='Baseline containing the finding to approve.',
    )

    selector = parser.add_mutually_exclusive_group(required=True)
    selector.add_argument(
        '--finding',
        type=int,
        help='1-based index of the finding in the sorted baseline output.',
    )
    selector.add_argument(
        '--approval-id',
        help='Existing approval id to renew or replace.',
    )

    parser.add_argument(
        '--expires',
        required=True,
        help=(
            'Expiry timestamp (ISO-8601), a date such as 2026-11-30 (end of day), '
            'or "month-end".'
        ),
    )
    parser.add_argument(
        '--approved-by',
        required=True,
        help='Identity of the security reviewer creating this approval.',
    )
    parser.add_argument(
        '--reason',
        required=True,
        help='Auditable reason for the approval.',
    )
    parser.add_argument(
        '--key-file',
        help=(
            'File containing the approval signing key. Defaults to '
            'DETECT_SECRETS_APPROVAL_KEY_FILE or DETECT_SECRETS_APPROVAL_KEY.'
        ),
    )
    parser.add_argument(
        '--json',
        action='store_true',
        help='Print the resulting decision summary as JSON.',
    )

    return cast(argparse.ArgumentParser, parser)


def parse_args(args: argparse.Namespace) -> None:
    if args.action != 'approvals':
        return

    try:
        args.expires_at = approvals.parse_expiry(args.expires)
    except approvals.ApprovalError as e:
        raise argparse.ArgumentTypeError(str(e))
