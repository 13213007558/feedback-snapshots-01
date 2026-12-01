# Emergency patch release window demo

A self-contained, local in-toto sample for an emergency patch that must ship
inside a short window. It shows how a verification run can be committed to a
single point in time that every layout checks against, and how an approval
window narrows the dates on which the release is accepted.

## Layout under test

The script generates fresh ed25519 keys at runtime and builds this hierarchy
in a temporary directory (no fixture files are needed):

```
root layout              expires 2026-12-01T18:00:00Z
├── step "build-one"  →  sublayout expires 2026-12-01T10:00:00Z
└── step "build-two"  →  sublayout expires 2026-12-01T12:00:00Z
```

The root layout and each sublayout carry their own independent `expires`
value. The sublayouts are empty, so no link metadata is required.

## What the scenarios demonstrate

1. **First check crosses an expiration mid-run.** Verification is initiated at
   09:00 with `verification_time` fixed. While the run is in progress the
   (mocked) wall clock advances to 11:00, crossing the 10:00 expiration of
   `build-one`. The run still passes because every layout — root and both
   sublayouts — is judged against the fixed 09:00 instant.
2. **Re-initiated at 11:00.** A new run commits to 11:00. `build-one` has now
   expired, so verification fails with `LayoutExpiredError`. The message names
   both the layout expiration (`10:00`) and the committed verification time
   (`11:00`), making it clear which time was used.
3. **Approval window narrows the release date.** At 11:00 the layouts are
   otherwise valid, but an approval window of `[08:00, 10:00]` rejects the run
   with `ApprovalWindowError` before any expiration check would fail.
4. **Legacy behavior is unchanged.** With no `verification_time`, the current
   wall clock is used. At 19:00 the root layout (expired at 18:00) is rejected
   exactly as before this change.

## Run it

```bash
python demo/release-window/run_demo.py
```

## Related API

- `verifylib.in_toto_verify(..., verification_time=..., approval_window=...)`
- CLI flags: `--verification-time` and `--approval-window NOT_BEFORE NOT_AFTER`
  on `in-toto-verify`.

Both time arguments accept ISO-8601 strings (or timezone-aware datetimes via
the library API). When `verification_time` is omitted, verification falls back
to the current UTC wall clock, so existing projects keep their old behavior.
