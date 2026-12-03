# Review preview: per-field and per-preview read quotas

FB-20261204-WORK-57208 / UID 57208

A review page reads only the first records of an incoming CSV. Ops sets
two quotas:

- a per-field length limit (`max_field_size`);
- a read quota for the whole preview (`max_read_bytes`).

Both an ordinary stream and a file read must use the same criterion, and the
existing row-separator auto-detection must keep working. The preview must
tell the caller which records were handed over before the quota ended.

## API

```ruby
CSV.preview(source, max_read_bytes: n, max_field_size: m, **options)
# => CSV::PreviewResult

CSV.new(io, max_read_bytes: n) # ordinary path, raises CSV::ReadLimitError
```

`CSV.preview` accepts:

- a CSV `String` (wrapped in a `StringIO`);
- a `StringIO` or any chunked IO;
- a `File` (open) or a path (opened and closed by the preview).

Each call creates a fresh parser and `ReadBudget`. A second preview in the
same process starts from its own allowance; nothing is shared with the first.

## Result

| member | meaning |
| --- | --- |
| `rows` / `to_a` | complete logical records actually delivered |
| `read_bytes` | bytes returned by the underlying source |
| `read_count` | source reads that returned data |
| `read_attempts` | read attempts including EOF probes |
| `read_limit` | configured byte quota |
| `max_field_size` | configured field quota |
| `complete?` | reached EOF without a quota stop |
| `limited_out?` | the byte quota ended the preview |

`CSV.preview` raises `CSV::PreviewLimitError` when the byte quota stops it;
`error.result` still carries the delivered rows and the counts above.
The field quota keeps its usual `CSV::MalformedCSVError` and is checked only
after the whole logical record has been read.
`CSV::ReadLimitError` is raised on the plain `CSV.new` path.

## Fixture

`fixtures/incoming.csv` has four logical records and one quoted field that
spans two physical lines:

```
id,name
1,alpha
2,"two
lines"
3,gamma
```

With `row_sep: "\n"` and `max_read_bytes: 20`, the first two records are
delivered, the third read attempt is refused, and the multi-line record is
never emitted as a partial row.

## Run the acceptance demo

```sh
sh .feedback/ruby-env.sh ruby -Ilib examples/review_preview/run_demo.rb
```

The demo runs the same fixture through a `String`, a `StringIO`, a real
`File` and a 7-byte `SegmentedInput`, and asserts the same delivered rows,
the same real read count and the same stop for each. It also starts a second
preview in the same process and shows that its allowance is fresh.

## Tests

```sh
sh .feedback/ruby-env.sh ruby -Ilib -Itest test/csv/parse/test_preview.rb
sh .feedback/ruby-env.sh ruby run-test.rb   # full upstream suite
```
