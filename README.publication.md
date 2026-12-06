# Resumable XML publication

`Evtx.Publication` publishes one XML fragment per record and advances a
checkpoint only after the receiver has durably committed that record.

```python
from Evtx.Publication import LocalXmlSink, publish

sink = LocalXmlSink("/var/lib/evtx-out")
report = publish("Security.evtx", sink, checkpoint_path="/var/lib/evtx-out/checkpoint.json")
print(report.status, len(report.committed), len(report.failures))
```

A checkpoint stores the source path and SHA-256, the chunk index and offset,
the record index, offset, and record number, and the length and SHA-256 of the
receiver manifest. On retry the manifest is authoritative: a checkpoint that
lags it is advanced to the last committed entry, and one that claims an entry
the receiver does not have is rejected.

Reports distinguish these outcomes:

- `chunk_unverified`: the chunk failed its magic or header/data checksum check,
  so none of its records were read or written. Earlier verified chunks remain.
- `write_failed`: the chunk verified and XML serialization succeeded, but the
  receiver failed before committing the fragment. `partial_bytes` records how
  much of the fragment was staged.
- `serialization_failed`: the chunk verified but python-evtx could not render
  a record.
- `partial` / `completed`: the caller stopped early (`max_chunks`) or reached
  the end of the log.

`LocalXmlSink` stages each fragment, fsyncs it, renames it into `incoming/`,
and appends to `manifest.jsonl` before returning. `FailWrite(chunk_index,
record_index, fraction=0.5)` injects a mid-record failure for testing.

## Verification model

The publisher does not assume that every enumerated chunk is intact: each
chunk is checked for magic, header checksum, and data checksum before any of
its records are read. Only a fully verified chunk is traversed. Within it, XML is serialized first (any rendering error is
`serialization_failed`), then the sink stages, fsyncs, atomically renames and
appends to the manifest. The checkpoint write is the final step, and it
records the source identity plus the manifest prefix hash so a stale or
foreign checkpoint is rejected before the next record is touched.
