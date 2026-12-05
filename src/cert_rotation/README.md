# In-process certificate / private key rotation

`cert_rotation` rotates the certificate and private key served by a
pyOpenSSL server without disturbing connections that were already created.

## Guarantees

- **New connections only.** A `Connection` keeps the `Context` it was built
  with. `CertificateRotationManager.new_server_connection()` always uses the
  currently approved context, so a rotation never changes an existing
  connection's handshake material.
- **Rejected candidates leave the old pair usable.** A candidate is built on
  a throw-away `OpenSSL.SSL.Context` and validated before it is published.
  Validation has two layers:
  1. `public_key_match` - a pure-Python comparison of the certificate public
     key against the private key's public numbers;
  2. `openssl_private_key_check` / `context_build` - OpenSSL's own
     `SSL_CTX_use_PrivateKey` / `SSL_CTX_check_private_key` on the
     throw-away context.
  On any failure the approved version, its context and its version counter
  are untouched.
- **Auditable, key-free trail.** Material versions store the public
  certificate PEM, serial number, validity window and SHA-256/SHA-1
  fingerprints; the rotation ledger stores every accept/reject decision with
  the failure stage and the approved version afterwards. Private keys are
  generated in memory, loaded into OpenSSL for validation, and are never
  serialised or written to the audit output.
- **Fingerprints come from the wire.** Each memory-BIO handshake records the
  certificate the *client* actually received (`get_peer_certificate`) and
  its SHA-256 fingerprint, so the observed identity can be compared directly
  with the approved material.

## Layout

- `manager.py` - `CertificateRotationManager`, validation and audit ledger.
- `materials.py` - in-memory RSA material generation and fingerprints.
- `memory.py` - memory-BIO handshake/shutdown driver with failure stages.
- `scenarios.py` - the full rotate-vs-existing-connection scenario.

Run the worked example (no sockets, no network):

```
.venv/bin/python examples/cert_rotation_demo.py
```

It writes a public-only audit document to
`$TMPDIR/cert_rotation_audit.json`.
