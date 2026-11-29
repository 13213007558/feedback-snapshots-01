# Selective restore from a solid 7z archive

A solid 7z block compresses several members together, so restoring one selected
member forces the decompressor to pass through neighboring members that the
caller may not be allowed to restore. These examples keep two information
channels separate:

- `selective_restore.py` — background restore service. The public progress
  callback and `RestoreProgress` only ever mention allow-listed members. A
  `threading.Event` and the `finished` flag signal that a file is fully written
  and CRC-verified. An optional privileged diagnostic callback writes
  anonymized solid-traversal evidence (block index + opaque member index, no
  names or sizes) to an owner-only (`0600`) log.
- `demo_solid_restore.py` — builds a small local solid archive, runs the
  restore in a background thread, and self-checks the public callback, the
  destination directory, the final progress, and the diagnostic log.

Run:

```
python3 examples/demo_solid_restore.py
```
