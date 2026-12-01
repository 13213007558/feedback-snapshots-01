# Offline schema bundle

A self-contained, relocatable set of JSON Schemas plus a catalog that rewrites
external identifiers to files inside this repository, so every validation can
be replayed with no network access.

## Layout

```
catalog/catalog.json          external $id/$ref  ->  in-repo file
schemas/roots/
  root-relative.json          root reached through RELATIVE file references
  root-catalog.json           root reached through EXTERNAL ids (catalog rewrite)
  root-broken.json            root with one catalog entry that cannot replay
schemas/shared/types.json     the shared document (canonical external $id)
schemas/decoy/types.json      SAME basename, DIFFERENT content; never referenced
schemas/cycle/node-a|b.json   two documents referencing each other (legal cycle)
instances/                    data used to drive validation
tools/offline_inventory.py    inventory + offline replay + dist materializer
tools/run_demo.sh             end-to-end demonstration
build/                        generated manifest, report, dist, demo log
```

## The two roots reach one shared document from different bases

* `root-relative.json` uses relative `$ref`s (`../shared/types.json`), so the
  shared document is reached through a `file:` retrieval URI.
* `root-catalog.json` uses the external identifier
  `https://schemas.example.net/shared/types.json`, which the catalog rewrites
  to the very same `schemas/shared/types.json`.

The inventory keys documents by physical path, so both routes collapse into a
single entry that lists both access routes and the effective identifier in
effect on each route. `schemas/decoy/types.json` has the same basename but
incompatible content and is never loaded; it is excluded from the inventory.

## Circular references vs missing dependencies

The walker classifies every edge as one of:

* `new`     - first time this physical document is entered.
* `reuse`   - an already-loaded document reached again (diamond / cross-root).
* `cycle`   - a back-edge to a document on the active walk stack. This is a
              legal reuse, not an error; validation terminates normally.
* `missing` - a reference whose identifier has no replayable local target.

`root-broken.json` references `https://schemas.example.net/missing/ghost.json`;
the catalog maps it to `schemas/missing/ghost.json`, which deliberately does
not exist. The inventory and the replay both name this exact reference.

## Commands

```bash
# 1. dependency inventory (machine-readable manifest + human-readable report)
python tools/offline_inventory.py --bundle-root . inventory \
  --catalog catalog/catalog.json \
  --root schemas/roots/root-relative.json \
  --root schemas/roots/root-catalog.json \
  --root schemas/roots/root-broken.json \
  --manifest build/inventory.json --strict      # exits 1: one dead registration

# 2. offline replay of one root/instance pair (catalog only, never network)
python tools/offline_inventory.py --bundle-root . replay \
  --catalog catalog/catalog.json \
  --root schemas/roots/root-catalog.json \
  --instance instances/valid.json

# 3. self-contained dist whose relative $ids become absolute file: URIs,
#    so the unmodified check-jsonschema CLI works offline with no extra flags
python tools/offline_inventory.py --bundle-root . materialize --output build/dist
(cd build/dist && check-jsonschema \
  --schemafile schemas/roots/root-relative.json instances/valid.json)
```

Replay exit codes: `0` valid, `1` instance failed schema validation,
`2` a reference could not be replayed offline.

## Why materialization is needed

A bare or relative `$id` is not automatically anchored to a document's own
retrieval URI by the underlying `referencing` resolver, so deep relative
references can resolve against the process working directory instead of the
schema's location. Source schemas keep relocatable relative `$id`s; the
`materialize` step rewrites them to each dist file's absolute `file:` URI,
which the stock `check-jsonschema` CLI resolves correctly. The in-process
`replay` command performs the same anchoring without writing a dist.

Run `bash tools/run_demo.sh` to execute all three stages and capture the log to
`build/demo-output.txt`.
