import argparse
import json
import os
import sys
import textwrap
from typing import Any
from typing import Dict
from typing import List
from typing import Optional

from detect_secrets.__version__ import VERSION
from detect_secrets.core import approval as approval_module
from detect_secrets.core import baseline
from detect_secrets.core import scan
from detect_secrets.core.log import log
from detect_secrets.core.secrets_collection import SecretsCollection
from detect_secrets.core.usage import ParserBuilder
from detect_secrets.util import color
from detect_secrets.util import git


def main(argv: Optional[List[str]] = None) -> int:
    try:
        args = parse_args(argv)
    except ValueError:
        return 1

    if args.verbose:    # pragma: no cover
        log.set_debug_level(args.verbose)

    # Find all secrets in files to be committed
    secrets = SecretsCollection()
    for filename in args.filenames:
        secrets.scan_file(filename)

    if args.baseline:
        return _handle_with_baseline(args, secrets)

    if secrets:
        _print_blocked(secrets, args.json)
        return 1

    return 0


def _handle_with_baseline(
    args: argparse.Namespace,
    secrets: SecretsCollection,
) -> int:
    """Evaluate findings against the baseline's formal approvals.

    A baseline entry on its own does not authorize a finding: expired records,
    copied markers, changed identities, and inline comments all remain
    blocking. Only a verified, unexpired approval suppresses a finding.
    """
    key = approval_module.load_key()
    when = approval_module.current_time()

    legacy_identities = approval_module.legacy_identities_from_baseline(args.baseline)
    approved = {
        approval.identity
        for approval in args.baseline.approvals
        if approval.identity is not None
        and approval.status(key, when)[0] == approval_module.STATUS_APPROVED
    }

    suppressed = set()
    blocking = SecretsCollection()
    inline_ignored: List[Any] = []
    markers = approval_module.markers_for_files(args.filenames)

    for filename, secret in secrets:
        secret_identity = approval_module.identity(secret)
        marker_claimed = bool(
            approval_module._marker_ids_for_line(
                markers,
                secret.filename,
                secret.line_number,
            ),
        )
        if secret_identity in approved:
            suppressed.add(secret_identity)
        elif secret_identity in legacy_identities and not marker_claimed:
            # Legacy baseline entries remain backwards-compatible ignores, but
            # are reported separately from formal approvals in the summary.
            suppressed.add(secret_identity)
        else:
            blocking[filename].add(secret)

    # Explicitly scan allowlisted lines so that the summary distinguishes an
    # inline ignore from a formal approval.
    for filename in args.filenames:
        try:
            for secret in scan.scan_for_allowlisted_secrets_in_file(filename):
                inline_ignored.append(secret)
        except Exception:
            # The allowlist scan is diagnostic only; it must never mask a
            # blocking finding.
            pass

    summary = baseline.decision_summary(
        blocking,
        approvals=args.baseline.approvals,
        legacy_identities=legacy_identities,
        inline_ignored=inline_ignored,
    )

    if blocking:
        _print_blocked(blocking, args.json, summary=summary)
        return 1

    # Only attempt baseline modifications if we don't find any new secrets.
    is_modified = should_update_baseline(
        args.baseline,
        scanned_results=secrets,
        filelist=args.filenames,
        baseline_version=args.baseline_version,
    )

    if is_modified:
        retained = _retained_approvals(
            args.baseline,
            secrets,
            key,
            when,
        )

        if args.baseline_version != VERSION:
            with open(args.baseline_filename) as f:
                old_baseline = json.loads(f.read())

            # Override the results, because this has been updated in `should_update_baseline`.
            old_baseline['results'] = args.baseline.json()
            if retained:
                old_baseline['approvals'] = [
                    approval.json()
                    for approval in sorted(retained, key=lambda item: item.id)
                ]
            else:
                old_baseline.pop('approvals', None)

            baseline.save_to_file(
                baseline.upgrade(old_baseline),
                filename=args.baseline_filename,
            )
        else:
            args.baseline.approvals = retained
            baseline.save_to_file(args.baseline, filename=args.baseline_filename)
        print(
            'The baseline file was updated.\n'
            'Probably to keep line numbers of secrets up-to-date.\n'
            'Please `git add {}`, thank you.\n\n'.format(args.baseline_filename),
        )
        print_decision_summary(summary)
        return 3

    return 0


def _retained_approvals(
    collection: SecretsCollection,
    scanned: SecretsCollection,
    key: Optional[bytes],
    when: Any,
) -> List[Any]:
    """Drop approvals for findings that no longer exist.

    Copying the same content to a new file creates a new identity, so the
    copied finding never inherits the original file's approval. An approval
    only survives while its exact identity is still present.
    """
    current_identities = {
        approval_module.identity(secret)
        for _, secret in scanned
    }
    output = []
    for approval in collection.approvals:
        if approval.identity is None:
            continue

        status, _ = approval.status(key, when)
        if approval.identity not in current_identities:
            continue

        # Keep expired or malformed decisions attached to the finding so that
        # they remain visible in the next decision summary and review queue.
        if status in approval_module.ALLOWED_STATUSES or status in approval_module.REVIEW_STATUSES:
            output.append(approval)

    return output


def _print_blocked(
    secrets: SecretsCollection,
    as_json: bool,
    summary: Optional[Dict[str, Any]] = None,
) -> None:
    if as_json:
        output = baseline.format_for_output(secrets)
        if summary is not None:
            output['review'] = summary
        print(json.dumps(output, indent=2))
    else:
        pretty_print_diagnostics(secrets)
        if summary is not None:
            print_decision_summary(summary)


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    """
    :raises: ValueError
    """
    output = ParserBuilder().add_pre_commit_arguments().parse_args(argv)
    if output.baseline:
        raise_exception_if_baseline_file_is_unstaged(output.baseline_filename)

    return output


def raise_exception_if_baseline_file_is_unstaged(filename: str) -> None:
    """
    We want to make sure that if there are changes to the baseline
    file, they will be included in the commit. This way, we can keep
    our baselines up-to-date.

    :raises: ValueError
    """
    if filename in git.get_changed_but_unstaged_files():
        print(
            f'Your baseline file ({filename}) is unstaged.\n'
            f'`git add {filename}` to fix this.',
        )
        raise ValueError


def should_update_baseline(
    secrets: SecretsCollection,
    scanned_results: SecretsCollection,
    filelist: List[str],
    baseline_version: str,
) -> bool:
    """
    :returns: True if changes occurred.
    """
    original = SecretsCollection.load_from_baseline({'results': secrets.json()})

    secrets.trim(scanned_results=scanned_results, filelist=filelist)

    if baseline_version != VERSION:
        return True

    if not secrets.exactly_equals(original):
        return True

    return False


def pretty_print_diagnostics(secrets: SecretsCollection, width: int = 80) -> None:
    # Header
    print(
        textwrap.fill(
            color.colorize(
                'ERROR: Potential secrets about to be committed to git repo!',
                color.AnsiColor.RED,
            ),
            width=width,
        ),
    )
    print()

    # Display found secrets
    for _, secret in secrets:
        print(secret)

    # Display the number of detected secrets
    print(f'\nTotal secrets detected: {len(secrets)}')

    # Display mitigation suggestions
    print('Possible mitigations:')
    wrapper = textwrap.TextWrapper(
        initial_indent='  - ',
        subsequent_indent='    ',
        width=width,
    )
    for suggestion in [
        'For information about putting your secrets in a safer place, '
        'please ask {0}'.format(os.environ.get('DETECT_SECRETS_SECURITY_TEAM', 'in #security')),

        'Mark false positives with an inline '
        '`{0}` comment'.format(color.colorize('pragma: allowlist secret', color.AnsiColor.BOLD)),
    ]:
        print(wrapper.fill(suggestion))

    print()
    print(
        textwrap.fill(
            'If a secret has already been committed, visit '
            'https://help.github.com/articles/removing-sensitive-data-from-a-repository',
            width=width,
        ),
    )


def print_decision_summary(summary: Dict[str, Any]) -> None:
    """Print the reviewable decisions without treating display text as authority."""
    print('Decision summary (derived from current scan, time, and signed records):')
    print(f'  Evaluated at: {summary.get("evaluated_at")}')
    print(f'  Approval key: {summary.get("key_id") or "unavailable"}')

    counts = summary.get('counts', {})
    for status in sorted(counts):
        print(f'  {status}: {counts[status]}')
    print(f'  Summary digest: {summary.get("summary_digest")}')

    review = summary.get('review') or []
    if review:
        print('\nRequires review:')
        for decision in review:
            print(
                '  - {filename}:{line} [{type}] status={status} reason={reason}'.format(
                    filename=decision.get('filename'),
                    line=decision.get('line_number') or '-',
                    type=decision.get('type'),
                    status=decision.get('status'),
                    reason=decision.get('reason'),
                ),
            )
        print(
            '\nApproval markers and inline comments are claims, not authority. '
            'Only a verified, unexpired approval record matching this exact file '
            'and secret can suppress a finding.',
        )


if __name__ == '__main__':
    sys.exit(main())
