# CA trust chain diagnostics

This directory contains a self-contained reproduction for the report
"CA directory configured, client still fails with a generic verification
error". It walks the same three stages pyOpenSSL exposes and records what
each stage can and cannot prove.

## Run

```sh
.venv/bin/python diagnostics/ca_trust_chain.py --artifacts diagnostics/artifacts
```

Every run generates fresh RSA keys and certificates valid for ten minutes,
writes the material to a temporary directory, and performs the handshake
over memory BIOs (`Connection(ctx, None)`), so it needs no listening socket.
The previous artifacts are replaced.

## Stages

1. **Configuration read** — `Context.load_verify_locations(cafile, capath)`.
   The return value only says libssl accepted the arguments. For `capath`,
   no directory contents are read here.
2. **Certificate store** — `Context.get_cert_store()` with
   `X509_STORE_get0_objects` / `sk_X509_OBJECT_num`.
   An explicit `cafile` is parsed and inserted immediately (count 1).
   A `capath` stays at count 0 until a handshake performs the lookup.
3. **In-memory handshake** — the `set_verify(VERIFY_PEER, ...)` callback and
   `Connection.get_verified_chain()`. Only here does the library look a
   certificate up by subject-name hash and prove whether it was trusted.
   A passing run shows the depth-1 issuer fingerprint; a failure shows the
   public `X509VerificationCodes` value.

## What the evidence shows

- `cafile_control` and `capath_hashed_control` both pass, and the depth-1
  certificate is the same short-lived CA. This is the successful control.
- `capath_flat_unhashed` (a PEM file dropped in the directory without a
  `c_rehash` name) reports stage 1 **ok**, stage 2 count **0**, then fails at
  stage 3 with `ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY`. This is the
  "configured but never used" case: path exists, library never loaded it.
- `capath_empty`, `capath_missing`, `capath_is_regular_file` behave the same:
  load says ok, nothing enters the store, handshake fails.
- `capath_legacy_hash_only` is rehashed with the old `X509_NAME_hash` value.
  The modern lookup misses it just like an unhashed file, even though a
  hash-named file exists.
- `capath_hash_name_wrong_cert` has the correct modern hash name but the file
  contains a different CA with the same subject. Stage 3 shows the rogue
  certificate at depth 1 and fails with `ERR_CERT_SIGNATURE_FAILURE`, proving
  that a hash name existing is not the same as the right certificate being
  selected.
- `store_add_cert_control` adds the CA through `get_cert_store().add_cert`
  with no path at all and passes. The store itself is used by the handshake.
- `detached_store_directory` loads the same hashed directory into a
  standalone `X509Store`. That store never reaches the context, so the
  handshake fails. A store object existing is not the same as it being the
  context's store.
- `cafile_is_directory` is the only variant rejected at stage 1.

## Operational fix

- Use `capath` only after `c_rehash <dir>` with the OpenSSL that libssl links
  against. Check that every link name is `<modern subject hash>.0`.
- Prefer an explicit `cafile` bundle for a single, short-lived CA; it is
  parsed at stage 1 and gives immediate feedback through the store count.
- Never treat "directory exists" or "load_verify_locations returned" as proof
  of trust. Confirm with the verify callback or `get_verified_chain()` and
  compare the depth-1 fingerprint with the intended CA.

## Logging split

`artifacts/shared-report.md` carries only stage names, public
`X509VerificationCodes` names, and certificate fingerprints. The full
OpenSSL error queue text and terminal exception messages stay in
`artifacts/local-openssl-errors.log`.
