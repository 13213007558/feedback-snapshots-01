# Attribute operation rule — acceptance evidence

This directory contains the acceptance harness for the optional
`Net::SFTP::AttributePolicy` (per-field authorization for `SETSTAT` by path
and `FSETSTAT` by handle), plus the evidence it preserves from the session.

## Run

From the repository root, with the task's Ruby 3.3 environment:

```sh
sh .feedback/ruby-env.sh ruby -Ilib acceptance/attribute_policy_acceptance.rb
```

The script exits `0` when every check passes and `1` (or `2` for a harness
error) otherwise. It uses only the standard library plus the `net-sftp`
runtime dependency from `.feedback/Gemfile`; no test gems are required.

## What the harness does

It constructs a real `Net::SFTP::Session` — real SFTP framing, real
protocol-v4/v6 attribute encoding, and the real request/response event loop —
on top of a minimal SSH-channel double and an in-process **recording fake SFTP
peer**. The peer decodes every received `FXP_SETSTAT`/`FXP_FSETSTAT` with the
negotiated protocol version's own `Attributes` class, so the evidence is the
operations the server side actually received (the "fake server received"
contract), not just client-side intent.

For each of SFTP protocol versions **4 and 6** it runs:

1. **Path time update passes** — `sftp.setstat!(path, { atime:, mtime: })`;
   the peer records one `setstat` op whose decoded `atime`/`mtime` match.
2. **Handle time update passes** — `sftp.open!` then
   `sftp.fsetstat!(handle, { atime:, mtime: })` then `close!`; the peer records
   one `fsetstat` op targeting the issued handle.
3. **One mixed request with an unapproved attribute** —
   `{ mtime:, permissions: 0600, owner: "ops" }` under
   `AttributePolicy.maintenance_window` raises
   `Net::SFTP::AttributePolicyRejected`; the review lists
   `[:owner, :permissions]` as approval-required, `error.submitted?` is
   `false`, and the peer's operation and frame counters are unchanged
   (the whole change was not submitted).
4. **Capability vs approval are distinguishable** — a field the negotiated
   version cannot encode (`:mime_type` on v4; an unknown future field on v6)
   raises `Net::SFTP::UnsupportedAttributeError` with
   `unsupported_fields`; on v6 the same `:mime_type` is encodable but is an
   approval rejection under the maintenance rule.
5. **Combined request** carrying an allowed time field, an unapproved
   permission and a version-unsupported field is held back; the raised
   capability error's review still records the approval-gated field.
6. **Explicit approval closes the loop** — an `AttributeApproval` covering
   `permissions/owner/group` lets the owner+permissions+time request through,
   and the peer decodes `permissions == 0644`, `owner`, `group`, `mtime`.

## Evidence files

- `artifacts/received-operations.jsonl` — one JSON object per attribute
  operation the recording peer received, with `protocol_version`, `op`
  (`setstat`/`fsetstat`), `target` (path or handle), `request_id`, the exact
  `raw_attributes_hex` bytes, and the server-side `decoded_attributes`.
  Rejected attempts produce **no** line here.
- `artifacts/acceptance-report.json` — per protocol version: the policy
  configuration, every scenario's business disposition (submitted /
  approval_rejected / unsupported_attribute), the attached
  `AttributeReview` (decision buckets and fields), server operation deltas,
  the full check list, and totals. The v4 and v6 codec and approval results
  are keyed separately under `versions."4"` and `versions."6"`.
- `artifacts/acceptance-run.log` — captured stdout of the run.

The same contract is covered by the Minitest suite in
`test/test_attribute_policy.rb` (scripted sessions, both entries, both
protocol versions, error types, option shapes, and `Operations::File#setstat`).
Run the whole suite with the project test dependencies:

```sh
ruby -Ilib -Itest test/test_all.rb
```
