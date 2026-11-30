# Staged contract: edit draft vs. approve delivery

One `Dry::Validation::Contract` serves two stages. The schema (including
generated default values) always runs; business rules opt into the stage where
their dependencies are meaningful.

## Files

- `article_contract.rb` — the contract. It contains:
  - a nested `audit` hash whose `status` / `version` get schema-generated
    defaults,
  - a rule depending on several fields (`audit.status` + `audit.reviewer`),
  - an `.each` rule validating individual `items` entries,
  - an approval-only rule that can be forced to raise through per-call context.
- `run_scenarios.rb` — interleaves a missing-field draft with a submittable
  approval input, forces one rule to raise, then re-runs without the flag and
  finally calls the contract without selecting a stage.

## Run

```sh
sh .feedback/ruby-env.sh ruby -I. -Ilib examples/staged/run_scenarios.rb
```

## Reading the trace

Every rule produces an `ExecutionRecord` on `result.rule_executions`, with one
of four outcomes:

- `:executed` — the block ran; `error_paths` lists any field paths it added.
- `:skipped_for_stage` — the rule belongs to another stage.
- `:skipped_for_dependency` — a field the rule depends on failed the schema.
- `:error` — the block raised; the exception is captured on the record.

The selected stage is passed through the per-call context hash as `stage:`.
That key is consumed by the contract and is never visible inside rule blocks,
so the rest of the custom context stays available for the duration of the call
only. When no stage is given, stage-less callers keep the original result;
stage-registered rules simply report `:skipped_for_stage`.
