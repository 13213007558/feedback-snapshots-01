"""Migration drill: consumer group moves between two JetStream domains.

Mirrors the reported scenario:
- one consumer group receives device inventory from two subject groups
- subject filters change when migrating to the independent new domain
- both domains keep receiving independent producer writes
- cutover and rollback must leave each filter scope's changes applied
  exactly once, and late old-subject messages must not land in the wrong
  inventory
"""
import asyncio
import os
import time

import nats
import nats.js.api

OLD_HOST, OLD_PORT = os.environ["LAB_OLD_HOST"], int(os.environ["LAB_OLD_PORT"])
NEW_HOST, NEW_PORT = os.environ["LAB_NEW_HOST"], int(os.environ["LAB_NEW_PORT"])
OLD_DOMAIN = os.environ.get("LAB_OLD_DOMAIN", "old")
NEW_DOMAIN = os.environ.get("LAB_NEW_DOMAIN", "new")

STREAM = "INV"
DURABLE = "inv-workers"
QUEUE = "inv-workers"
GROUPS = ("alpha", "beta")

# Subject filters per domain: they change when migrating.
FILTERS = {
    "old": {"alpha": "devices.alpha.>", "beta": "devices.beta.>"},
    "new": {"alpha": "inventory.alpha.>", "beta": "inventory.beta.>"},
}
HEALTH = {"old": "health.old", "new": "health.new"}

inventories = {s: {g: [] for g in GROUPS} for s in ("old", "new")}
published = {s: {g: [] for g in GROUPS} for s in ("old", "new")}
late_old_on_new = []  # old-scope changes that crossed to the new domain late
health_lags = {"old": [], "new": []}
health_pub_failures = []
stop = asyncio.Event()


def group_of(subject):
    return "alpha" if ".alpha." in subject else "beta"


async def start_consumer_group(js, side, workers=2):
    """One consumer group (queue group) with a worker per member, demux by subject."""
    subs = []
    for _ in range(workers):
        cfg = nats.js.api.ConsumerConfig(
            durable_name=DURABLE,
            filter_subjects=[FILTERS[side][g] for g in GROUPS],
        )

        async def cb(msg, side=side):
            inventories[side][group_of(msg.subject)].append(msg.data.decode())
            await msg.ack()

        subs.append(
            await js.subscribe(
                FILTERS[side][GROUPS[0]],
                queue=QUEUE,
                durable=DURABLE,
                stream=STREAM,
                config=cfg,
                cb=cb,
                manual_ack=True,
            )
        )
    return subs


async def producer(js, side):
    n = 0
    while not stop.is_set():
        for g in GROUPS:
            cid = f"{side}-{g}-{n}"
            await js.publish(FILTERS[side][g], cid.encode())
            published[side][g].append(cid)
        n += 1
        await asyncio.sleep(0.03)


async def late_old_producer(js_new):
    """Old-scope changes that still arrive (on the new domain) after cutover."""
    await asyncio.sleep(1)
    for i in range(20):
        cid = f"late-old-alpha-{i}"
        await js_new.publish(FILTERS["old"]["alpha"], cid.encode())
        late_old_on_new.append(cid)
        await asyncio.sleep(0.05)


async def health_producer(nc, side):
    while not stop.is_set():
        try:
            await nc.publish(HEALTH[side], str(time.time()).encode())
        except Exception as e:
            health_pub_failures.append(repr(e))
        await asyncio.sleep(0.02)


async def health_watcher(nc, side):
    async def cb(msg):
        health_lags[side].append(time.time() - float(msg.data.decode()))

    await nc.subscribe(HEALTH[side], cb=cb)


async def main():
    nc_old = await nats.connect(f"nats://{OLD_HOST}:{OLD_PORT}")
    nc_new = await nats.connect(f"nats://{NEW_HOST}:{NEW_PORT}")
    js_old = nc_old.jetstream(domain=OLD_DOMAIN)
    js_new = nc_new.jetstream(domain=NEW_DOMAIN)

    for js, side in ((js_old, "old"), (js_new, "new")):
        try:
            await js.delete_stream(STREAM)
        except Exception:
            pass
        # The new domain's stream also still accepts the old subjects (late writes).
        subjects = [FILTERS[side][g] for g in GROUPS]
        if side == "new":
            subjects += [FILTERS["old"][g] for g in GROUPS]
        await js.add_stream(name=STREAM, subjects=subjects)

    # Pre-provisioned durables left over from earlier rehearsals: each domain's
    # consumer group still carries the *other* domain's (stale) filters.
    for js, side in ((js_old, "old"), (js_new, "new")):
        other = "new" if side == "old" else "old"
        await js.add_consumer(
            STREAM,
            config=nats.js.api.ConsumerConfig(
                durable_name=DURABLE,
                deliver_subject=f"deliver.{side}",
                deliver_group=QUEUE,
                filter_subjects=[FILTERS[other][g] for g in GROUPS],
            ),
        )

    tasks = [
        asyncio.create_task(health_watcher(nc_old, "old")),
        asyncio.create_task(health_watcher(nc_new, "new")),
        asyncio.create_task(health_producer(nc_old, "old")),
        asyncio.create_task(health_producer(nc_new, "new")),
        asyncio.create_task(producer(js_old, "old")),
        asyncio.create_task(producer(js_new, "new")),
    ]

    # Phase 1: consumer group active on the old domain.
    subs = await start_consumer_group(js_old, "old")
    await asyncio.sleep(5)

    # Phase 2: cutover to the new domain; filters change.
    for s in subs:
        await s.unsubscribe()
    subs = await start_consumer_group(js_new, "new")
    late = asyncio.create_task(late_old_producer(js_new))
    await asyncio.sleep(5)

    # Phase 3: rollback to the old domain.
    for s in subs:
        await s.unsubscribe()
    subs = await start_consumer_group(js_old, "old")
    await asyncio.sleep(5)

    # Phase 4: producers keep writing; re-attach to the new domain so the
    # consumer group catches up the totals there as well.
    for s in subs:
        await s.unsubscribe()
    subs = await start_consumer_group(js_new, "new")
    await asyncio.sleep(5)

    stop.set()
    for t in tasks:
        t.cancel()
    late.cancel()
    await asyncio.sleep(4)  # drain

    ok = True
    for side in ("old", "new"):
        for g in GROUPS:
            got = inventories[side][g]
            want = set(published[side][g])
            if side == "old" and g == "alpha":
                want |= set(late_old_on_new)
            dupes = len(got) - len(set(got))
            missing = want - set(got)
            foreign = [c for c in got if c not in want]
            print(f"[{side}/{g}] received={len(got)} published={len(want)} "
                  f"dupes={dupes} missing={len(missing)} foreign={len(foreign)}")
            if dupes or missing or foreign:
                ok = False
                if missing:
                    print(f"  missing sample: {sorted(missing)[:3]}")
                if foreign:
                    print(f"  foreign sample: {foreign[:3]}")
    leaked = [c for c in late_old_on_new if any(c in inventories["new"][g] for g in GROUPS)]
    print(f"late old-subject changes leaked into new inventories: {len(leaked)}")
    if leaked:
        ok = False
    for side, lags in health_lags.items():
        if lags:
            s = sorted(lags)
            p99 = s[int(len(s) * 0.99)]
            print(f"health[{side}] samples={len(s)} p99={p99*1000:.1f}ms")
            if p99 >= 0.3:
                ok = False
        else:
            print(f"health[{side}] no samples")
            ok = False
    print(f"health publish failures: {len(health_pub_failures)}")
    if health_pub_failures:
        ok = False
    for js, side in ((js_old, "old"), (js_new, "new")):
        info = await js.consumer_info(STREAM, DURABLE)
        print(f"consumer[{side}] filters={info.config.filter_subjects or info.config.filter_subject} pending={info.num_pending}")
        if info.num_pending:
            ok = False
    print("DRILL RESULT:", "PASS" if ok else "FAIL")
    await nc_old.close()
    await nc_new.close()


asyncio.run(main())
