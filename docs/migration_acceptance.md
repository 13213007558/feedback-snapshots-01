# Migration acceptance

The repository ships a repeatable acceptance harness under
`tools/migration_acceptance/`. It reconstructs the upgrade story in
three reconciliations:

- **Version discovery.** Compares auto-detection (`get_spec_version`) with
  the legacy `openapi_spec_validator_proxy`, flagging any input they
  disagree on.
- **Adopted validation semantics.** Records, per entry, which validator
  class ran, its declared version, the value validator actually used, and
  its meta-schema. A document-level PASS alone is not accepted as proof.
- **Release approval.** Prior PASS records are carried over only when
  fixture, entry, input version, semantics fingerprint, and a direct
  constraint probe all still match.

Fixtures include two spellings of the same nullable intent
(`nullable: true` in 3.0 versus `type: [string, null]` in 3.1) and a
3.2-only `query` operation. Entries cover auto-detection, explicit
selection for every version, and the `OpenAPIV3SpecValidator` alias.

Run `python -m tools.migration_acceptance.run` for the tables,
`--check` to compare against `report.golden.json`, and
`--release-gate` to block while any prior approval has lapsed.
See `tools/migration_acceptance/README.md` for the status definitions.
