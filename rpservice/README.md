# Relying-party passkey service (`rpservice`)

A thin application layer built on `webauthn` (py_webauthn) that models a
relying party phasing one passkey algorithm out while keeping already
registered credentials usable.

## What it guarantees

- **Algorithm evidence is bound at registration.** The COSE algorithm
  identifier is decoded from the authenticator's public key and stored on the
  `CredentialRecord` next to that key. There is no separate, spoofable field.
- **Registration evidence is matched to later use.** On every authentication
  the algorithm is re-derived from the stored COSE public key and compared to
  the record before the assertion is verified. A mismatch is classified
  `rejected_algorithm_mismatch` and the signature is never trusted.
- **Policy changes apply to in-flight ceremonies.** Registration options
  record the advertised algorithms, but the *current* policy is re-checked when
  the response arrives, so tightening approval after options are issued still
  blocks the sign-up (`rejected_policy_algorithm`).
- **Phase-out does not lock out existing credentials.** The policy only gates
  new registrations; historical records keep authenticating until revoked.
- **No half registrations.** A credential is written in a single
  `repository.add()` call reached only after every check passes. Verification
  failures, challenge failures, policy rejections and duplicates persist
  nothing; every attempt (allowed or rejected) is appended to the usage audit.

## Layout

- `enums.py` — stable string outcomes for registration and authentication.
- `models.py` — `CredentialRecord`, `PendingCeremony`, `UsageRecord`, results.
- `policy.py` — mutable set of algorithms still accepted for registration.
- `repository.py` — `InMemoryCredentialRepository`, the persistence stand-in
  with whole-record atomic `add` and an append-only usage history.
- `service.py` — `PasskeyService`, the ceremony orchestrator.

## Ceremony outcomes

Registration: `registered`, `rejected_policy_algorithm`,
`rejected_algorithm_mismatch`, `rejected_challenge`, `rejected_verification`,
`rejected_duplicate`.

Authentication: `authenticated`, `rejected_unknown_credential`,
`rejected_algorithm_mismatch`, `rejected_challenge`,
`rejected_verification`.

## Tests

`tests/rpservice/` drives the service with the fixed, public test credentials
shipped in this repository (`test_vectors.py`):

- legacy RS256 credential login after the RS256 phase-out;
- new ES256 registration and ES256 authentication with the bound algorithm;
- policy tightened *after* registration options were issued;
- failed/duplicate/stale ceremonies proving nothing partial is persisted;
- algorithm-confusion and bad-signature rejections with full usage history.

Run them with:

```sh
python -m unittest tests.rpservice.test_registration_flow tests.rpservice.test_authentication_flow
```
