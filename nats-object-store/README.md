# nats-object-store

JetStream Object Store client for the modern `nats-*` package family. Objects
are split into chunks and uploaded onto a unique **segment** per upload; a
metadata message on the object's metadata subject is the commit point that
switches the visible version.

## Two-phase rewrites

Writing the data segment and switching the visible version are separate
operations, so an operator-approved rewrite can be uploaded ahead of the
actual cut-over:

```python
from nats.object_store import ObjectStore
from nats.object_store.bucket import fake_object_store

store = fake_object_store("TRUST")

# The currently approved trust list stays readable while the rewrite uploads.
staged = await store.stage("config/trust.json", new_trust_list_bytes)

# ... later, possibly after approval and maintenance window ...
info = await staged.commit()
```

### Expected-revision commits

Pass `expected_revision` to commit only against the version the approval was
based on. If another writer has already published a newer version under the
same name, the commit is rejected and this upload's uncommitted segment is
purged — stale data never accumulates:

```python
current = await store.get_info("config/trust.json")
staged = await store.stage("config/trust.json", approved_rewrite_bytes)
try:
    await staged.commit(expected_revision=current.revision)
except UploadConflictError:
    # A newer version exists; staged chunks were already cleaned up.
    ...
```

`store.put(name, data)` stages and commits in one call; `store.create(name,
data)` only commits when no live version exists (`expected_revision=0`).

## Reading and deleting

```python
result = await store.get("config/trust.json")  # verifies size and SHA-256 digest
result.data
await store.delete("config/trust.json")        # soft delete, data segment purged
await store.list()
```

## Fake broker

`fake_object_store` / `fake_broker` provide an in-memory broker for tests
without a NATS server. Every normal upload receives a distinguishable segment;
`broker.segments()` reports how many chunks and bytes each segment still
retains, which makes staged-vs-committed retention directly assertable.

## Real JetStream

```python
from nats.jetstream import new as new_jetstream
from nats.object_store.bucket import create_object_store, object_store

js = new_jetstream(nats_client, strict=True)
store = await create_object_store(js, "TRUST")
store = await object_store(js, "TRUST")  # bind to an existing bucket
```

The backing stream is named `OBJ_<bucket>` on subjects `$O.<bucket>.>` with
rollup headers enabled and direct gets allowed.
