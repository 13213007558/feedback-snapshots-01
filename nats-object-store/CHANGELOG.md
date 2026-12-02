# Changelog

## 0.1.0

- Initial JetStream ObjectStore client: chunked uploads onto per-upload
  segments, metadata-driven version switching, SHA-256 digest verification.
- Two-phase writes: `stage()` uploads the data segment while `commit()`
  performs the visible switch at a later time; aborted or failed stages purge
  their own segment.
- `StagedUpload.commit(expected_revision=...)` for optimistic concurrency; a
  stale revision rejects the switch and cleans up the uncommitted segment.
- In-memory `FakeBroker` that allocates a distinguishable segment per upload
  for deterministic testing without a NATS server.
