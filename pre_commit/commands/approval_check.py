from __future__ import annotations

import argparse
import json
import os
from collections.abc import MutableMapping

from pre_commit import output
from pre_commit.approvals import ApprovalPolicy
from pre_commit.approvals import ReconciliationRow
from pre_commit.clientlib import load_config
from pre_commit.commands.run import _get_skips
from pre_commit.repository import _hook_installed
from pre_commit.repository import all_hooks
from pre_commit.store import Store


def _format_row(row: ReconciliationRow, skipped: bool) -> str:
    if skipped:
        status = 'SKIPPED '
    elif row.approved:
        status = 'APPROVED'
    else:
        status = 'DENIED  '
    cached = 'yes' if row.installed else 'no '
    line = (
        f'[{status}] {row.hook_id:<24} purpose={row.purpose:<10} '
        f'cached={cached} fp={row.fingerprint} env={row.env_path}'
    )
    if not row.approved and not skipped:
        line += f'\n    reason: {row.reason}'
    return line


def approval_check(
        config_file: str,
        store: Store,
        args: argparse.Namespace,
        environ: MutableMapping[str, str] = os.environ,
) -> int:
    """Reconcile per-project hook approvals with resolved environments.

    This is the pre-run check: it never installs environments and never
    executes hooks.  A hook whose environment is already cached elsewhere is
    still reported against this project's approval policy.
    """
    config = load_config(config_file)
    hooks = [
        hook
        for hook in all_hooks(config, store)
        if not args.hook or hook.id == args.hook or hook.alias == args.hook
        if args.hook_stage in hook.stages
    ]

    policy = ApprovalPolicy.from_sources(
        config.get('approvals') or [],
        getattr(args, 'approval_file', None),
        getattr(args, 'purpose', None),
        environ,
    )

    if not policy.active:
        output.write_line(
            'No hook approval policy is configured '
            '(add an `approvals:` section to the config or pass '
            '`--approval-file`); the approval gate is not enforced.',
        )
        return 0

    skips = _get_skips(environ)
    installed = {
        hook.install_key: _hook_installed(hook)
        for hook in hooks
    }
    rows = policy.reconcile(hooks, installed)
    skipped_ids = skips

    if getattr(args, 'as_json', False):
        payload = {
            'purpose': policy.purpose,
            'policy_source': policy.source or 'config',
            'rows': [
                {
                    **row._asdict(),
                    'skipped': (
                        row.hook_id in skipped_ids or
                        row.alias in skipped_ids
                    ),
                }
                for row in rows
            ],
        }
        output.write_line(json.dumps(payload, indent=2, sort_keys=True))
    else:
        output.write_line(
            f'Approval reconciliation (purpose={policy.purpose!r}, '
            f'policy={policy.source or "config"}):',
        )
        denied = 0
        for row in rows:
            skipped = (
                row.hook_id in skipped_ids or row.alias in skipped_ids
            )
            output.write_line(_format_row(row, skipped))
            if not row.approved and not skipped:
                denied += 1
        active = [
            row for row in rows
            if row.hook_id not in skipped_ids and row.alias not in skipped_ids
        ]
        denied_active = sum(1 for row in active if not row.approved)
        if denied_active:
            output.write_line(
                f'{denied_active}/{len(active)} hook(s) lack approval for '
                f'purpose {policy.purpose!r}; `pre-commit run` will block '
                f'them before execution.',
            )
            return 1
        output.write_line(
            f'All {len(active)} active hook(s) are approved for purpose '
            f'{policy.purpose!r}.',
        )
    return 1 if any(
        not row.approved and
        row.hook_id not in skipped_ids and
        row.alias not in skipped_ids
        for row in rows
    ) else 0
