# Restricted per-record outbound for CSV

This example adds and exercises a **column-restricted, record-by-record
outbound path** for the `csv` gem: customer-service CSV containing multi-line
notes is streamed from an IO to a partner group, but only an approved allowlist
of columns is disclosed.

The implementation lives in `lib/csv/restricted_outbound.rb`
(`CSV::RestrictedOutbound`, `CSV::DeliveryReport`, `CSV::DeliveryEntry`) and is
exposed through two convenience methods:

```ruby
# One-shot: stream + project + write + ledger
report = CSV.publish_restricted(
  File.open("fixtures/support_notes.csv", "r:UTF-8"),
  "out/partner_export.csv",
  columns: %w[ticket_id channel customer_note follow_up_at],
)

# Or build the publisher once
publisher = CSV.restricted_outbound(io, columns: [0, 2, 5])
report    = publisher.publish(destination)
```

`columns` accepts header names (`String`/`Symbol`, resolved against the fully
parsed header record) or zero-based indices (negative indices count from the
end). The approved columns are emitted in the order given.

## Boundary semantics

- **Projection happens at the complete logical record boundary.** The parser
  first merges quoted fields that span multiple physical lines (including input
  delivered in tiny segments/chunks). Only then are approved fields selected.
  Raw byte positions or partial physical lines never determine disclosure.
- **Fidelity is inherited from the standard writer.** Approved notes keep
  embedded newlines, doubled quotes (`"` → `""`) and the nil/empty distinction:
  an empty unquoted field parses as `nil` and is written as an empty field; an
  empty quoted field `""` stays an empty string and is re-quoted.
- **Delivery is ledgered per logical record.** Each reached record is
  `:published` once its whole encoded line is accepted (and flushed), or
  `:partial` if the destination fails while accepting it. The run stops at
  that failure; later records are never pulled from the source and are
  `:pending` for a finite source via
  `report.classification(total_records: n)`. The report retains only projected
  (approved) fields, so the ledger itself cannot leak restricted columns.
- The ordinary CSV paths (`CSV.read`, `CSV::Table#to_csv`, `CSV.generate`,
  `CSV#each`, ...) are unchanged and still return every original field.

## Fixture

`fixtures/support_notes.csv` contains four logical records and six columns:

| column | disclosed | notes |
| --- | --- | --- |
| `ticket_id` | yes | `T-57205-001` … `T-57205-004` |
| `channel` | yes | `web-chat`, `phone`, `email`, `sms` |
| `customer_note` | yes | multi-line notes with newlines, commas and doubled quotes; one contains literal `,,` |
| `follow_up_at` | yes | includes a normal timestamp, an empty unquoted field (`nil`) and an empty quoted field (`""`) |
| `internal_note` | **no** | restricted internal remarks, including a phone marker and a multi-block note |
| `agent` | **no** | internal agent ids |

## Run the acceptance demo

From the repository root (the same Ruby environment used by the task baseline):

```sh
sh .feedback/ruby-env.sh ruby -Ilib examples/restricted_outbound/run_demo.rb
```

It runs 40+ assertions with hard `exit 1` on any failure and:

1. parses the fixture and checks multi-line/quote/empty semantics;
2. writes `out/partner_export.csv` for real and reads it back with `CSV.read`,
   asserting every approved field is identical and no restricted marker leaks;
3. feeds the same bytes through a 9-byte `SegmentedInput`
   (`out/partner_export_segmented.csv`) and asserts field-for-field fidelity
   (the two happy exports are byte-identical);
4. writes `out/internal_full_export.csv` via `CSV::Table#to_csv` and asserts
   all six original columns and restricted notes survive the internal export;
5. stages `FlakyPartnerTarget` to abort while writing the **second** record
   (`T-57205-002`), persisting only a 102-byte prefix, then verifies:
   - record 1 `T-57205-001` is **已发布 / published** (complete line on disk);
   - record 2 `T-57205-002` is **部分写出 / partial** (error carried in the
     report; the aborted file fails strict CSV read-back with
     `CSV::MalformedCSVError: Unclosed quoted field`);
   - records 3–4 `T-57205-003/004` are **尚未消费 / pending** (never written,
     still intact in the source);
   - `out/delivery-report.json` records the full ledger, classifications and
     SHA-256 hashes of every artifact.

The captured console transcript is `out/verification.log`.

## Tests

The library behavior is covered by `test/csv/test_restricted_outbound.rb`
(12 test cases, 200+ assertions), including segment sizes from 1 to 64 bytes,
missing-column errors, header-less index mode, the staged abort ledger and the
`raise_on_delivery_error` wrapper:

```sh
/opt/homebrew/opt/ruby@3.3/bin/ruby -Ilib -Itest test/csv/test_restricted_outbound.rb
/opt/homebrew/opt/ruby@3.3/bin/ruby run-test.rb   # full upstream suite
```
