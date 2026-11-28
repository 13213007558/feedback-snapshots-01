# Time-bounded approvals

An **approval** is a structured, signed decision that a specific finding may remain in the
repository until a stated time. It is deliberately different from the two older mechanisms:

| Mechanism | Meaning | Authority |
| --- | --- | --- |
| Baseline entry without an approval | Finding already existed when the baseline was created | Legacy ignore; reported as `legacy_baseline` |
| `# pragma: allowlist secret` | Inline false-positive ignore | Never an approval; reported as `inline_ignored` |
| Approval record | Reviewer decision scoped to one finding and expiry | Authoritative only when verified, matching, and unexpired |

## Creating an approval

Set a signing key outside the repository:

```sh
export DETECT_SECRETS_APPROVAL_KEY_FILE=/secure/path/approval.key
```

Then approve a numbered finding from the baseline:

```sh
detect-secrets approvals .secrets.baseline \
    --finding 1 \
    --expires 2026-11-30 \
    --approved-by security@example.com \
    --reason "temporary demo configuration approved through month end"
```

`--expires` accepts an ISO-8601 timestamp, a date (end of that day), or `month-end`.
The command writes an `approvals` array plus a `decision_summary` to the baseline.

An approval is keyed by the **exact identity** of the finding:

- filename,
- secret hash,
- secret type.

Copying the same content to another file creates a new identity. The copied finding does not
inherit the original approval, even if the approval marker comment was copied with it.

## Reading the decision summary

`decision_summary` is derived from the current scan, the current time, and the signed records.
It includes:

- `evaluated_at`: the clock used for expiry decisions,
- `policy`: the rule applied,
- `key_id`: which signing key was used, if available,
- `counts` and `decisions` for every finding,
- `review`: expired, orphaned, and pending decisions that need a human,
- `summary_digest`: a digest over the summary contents,
- `approval_digest`: a digest over the approval records.

Statuses are:

- `approved`: verified signature, matching identity, and not expired,
- `expired`: verified record whose expiry has passed,
- `orphaned`: approval no longer matches any current finding,
- `pending_review`: unverified, malformed, copied, revoked, or otherwise not authoritative,
- `inline_ignored`: an inline allowlist pragma; explicitly not an approval,
- `legacy_baseline`: an older baseline entry with no formal approval.

The displayed text is informational. Only the structured record and its verification result
grant authority.

## Pre-commit behavior

`detect-secrets-hook` blocks on any finding that is not covered by an unexpired, verified
approval:

- The original file passes while its approval is valid.
- A copied file with the same secret and marker is blocked and enters review.
- Once the clock passes the expiry, the original file is blocked again and the decision is
  reported as `expired`.

The hook prints the decision summary on failure, and includes it under `review` in `--json`
output.

## Time control for testing

Set `DETECT_SECRETS_NOW` to an ISO-8601 timestamp to evaluate expiry at that instant:

```sh
DETECT_SECRETS_NOW=2026-12-01T00:00:01Z detect-secrets-hook config.py --baseline .secrets.baseline
```

Do not use this in production; it exists for reproducible tests and temporary projects.
