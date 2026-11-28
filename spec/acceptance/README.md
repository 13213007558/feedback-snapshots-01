# Federation consistency acceptance

Acceptance material for enabling a batch of tenant **domain aliases** on the
identity platform that exposes a partner entry point of
`WebFinger → issuer → login`. It checks the three things a relying party
actually depends on, instead of inferring a result from a tenant display name or
from a previous version of the configuration:

1. **Discovery** — does the login domain resolve, through WebFinger, to the
   issuer of the tenant it actually belongs to, and is that domain *confirmed*?
2. **Approved application** — is the requesting client in that tenant's live
   approved-client set?
3. **Identity claims** — do the issued ID Token's `iss` / `sub` / `aud`, and its
   JWKS-verified signature, bind to the same tenant, user and client?

## Why the platform layer exists

The engine's own WebFinger endpoint
(`DiscoveryController#webfinger_response`) echoes whatever `resource` it receives
and always returns the configured issuer; it does not know which hostnames a
tenant owns. "Is this alias confirmed for this tenant?" is therefore a host
identity-platform responsibility. The policy lives in plain Ruby here so it can
be reused by both the offline harness and the request spec:

- `federation_registry.rb` — `Federation::Tenant` and `Federation::Registry`.
  Routing keys off **confirmed domains only**. Display names and pending
  (not-yet-confirmed) aliases are never matched.
- `chain_verifier.rb` — `Federation::ChainVerifier`, an ordered chain of links
  (discovery → approved application → issuer → subject → audience → JWKS
  signature). The first failing link is where confirmation must stop. The
  cryptographic verdict is kept separate: a token can be perfectly signed and
  still belong to a broken federation.

## The two tenants and the one configuration change

| Login | Domain | Client | Tenant |
| --- | --- | --- | --- |
| R1 canonical (control) | `login.a.example` | `client-alpha` | tenant-a |
| R2 **confirmed alias login** | `acme.example` | `client-gamma` | tenant-a |
| R3 other tenant | `login.b.example` | `client-beta` | tenant-b |

All three complete discovery first. Then **one local configuration change** is
applied between discovery and issuance, with two coordinated effects on
tenant-a only:

- the confirmed alias `acme.example` is withdrawn (it moves to the pending set),
- the client `client-gamma` is de-authorized.

tenant-a's canonical domain/client and all of tenant-b are untouched.

## The three issued results

After the change, three real ID Tokens are still issued and verified:

- **R1 — complete federation chain, confirm.** Every link passes; the control
  proves the change did not widen its blast radius.
- **R2 — stop confirmation.** Discovery (alias withdrawn) and the
  approved-application check (client de-authorized) both fail against the live
  state. The token is still cryptographically well-signed and its `iss`/`sub`
  shape is sound — which is exactly why signature validity alone must not be
  read as federation validity.
- **R3 — complete federation chain, confirm.** The untouched tenant is
  unaffected.

## Running it

Offline, against the vendored gem set under `.venv` (no network, no database):

```sh
./script/federation-consistency
```

Under a normal development bundle:

```sh
bundle exec ruby spec/acceptance/federation_consistency_check.rb
```

The harness exits non-zero if the observed verdicts ever stop matching the
expected ones, so it is safe to wire into an acceptance gate.

The HTTP-level counterpart that drives the dummy application's real endpoints
(WebFinger JRD, `/.well-known/openid-configuration`, `/oauth/discovery/keys`,
and a password-grant ID Token) while reusing the same `ChainVerifier` is
`spec/requests/federation_consistency_spec.rb`, run with the rest of the suite
once the development gems (`rspec-rails`, `sqlite3`, `factory_bot`, …) are
installed:

```sh
bundle exec rspec spec/requests/federation_consistency_spec.rb
```
