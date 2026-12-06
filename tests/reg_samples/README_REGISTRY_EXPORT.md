# Typed-export snapshot fixtures

`snapshot_text.hive` and `snapshot_binary.hive` are tiny, deterministic
derivatives of `issue22.hive`. They share the same allocation layout and key
names; only value metadata differs:

- `snapshot_text.hive`: `DaylightName` is changed to the unnamed/default value,
  and `StandardStart` carries an unknown data type (`0x234`).
- `snapshot_binary.hive`: the same changes, plus `DaylightName` (now default)
  and `TimeZoneKeyName` are re-typed from `RegSZ` to `RegBin`. Existing string
  bytes are retained so the type change can be observed without altering the
  payload.

These are local-only fixtures for the typed-export tests. Digests are asserted
in `tests/test_registry_export.py`; changing either file requires updating the
digest and the expected behavior together.
