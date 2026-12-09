"""T11 acceptance probe: cancel exactly the revoked execution across a hot
OLD->NEW cutover while both PostgreSQL servers keep serving concurrent writes.

Runs inside the feedback Linux laboratory client container. Environment:
  LAB_OLD_HOST/PORT, LAB_NEW_HOST/PORT, LAB_USER, LAB_PASSWORD, LAB_DB
Optional knobs: T11_ROUNDS (default 20), T11_LOADERS (default 6),
T11_LOAD_SECONDS (default 45), T11_MODE (all|explicit|task|reuse|pool).

Prints T11LOG lines and a final T11_RESULT json line. Exits non-zero when any
acceptance invariant is violated.
"""

from __future__ import annotations

import asyncio
import json
import os
import statistics
import sys
import time
import uuid
from dataclasses import dataclass

import psycopg
from psycopg import errors as perr
from psycopg_pool import AsyncConnectionPool

RUN = uuid.uuid4().hex[:12]
OLD = dict(
    host=os.environ["LAB_OLD_HOST"],
    port=int(os.environ.get("LAB_OLD_PORT", "5432")),
    user=os.environ.get("LAB_USER", "lab"),
    password=os.environ.get("LAB_PASSWORD", "lab"),
    dbname=os.environ.get("LAB_DB", "lab"),
)
NEW = dict(
    host=os.environ["LAB_NEW_HOST"],
    port=int(os.environ.get("LAB_NEW_PORT", "5432")),
    user=OLD["user"],
    password=OLD["password"],
    dbname=OLD["dbname"],
)
ROUNDS = int(os.environ.get("T11_ROUNDS", "20"))
LOADERS = int(os.environ.get("T11_LOADERS", "6"))
LOAD_SECONDS = float(os.environ.get("T11_LOAD_SECONDS", "40"))
MODE = os.environ.get("T11_MODE", "all")
RELEASE_LIMIT_S = 1.0
P99_LIMIT_MS = 80.0

failures: list[str] = []
health_lat_ms: list[float] = []
health_errors: list[str] = []
round_reports: list[dict] = []


def log(msg: str) -> None:
    print(f"T11LOG {time.monotonic():8.3f} {msg}", flush=True)


def dsn(ep: dict) -> str:
    return (
        f"host={ep['host']} port={ep['port']} dbname={ep['dbname']} "
        f"user={ep['user']} password={ep['password']} connect_timeout=8 "
        f"application_name=t11-{RUN}"
    )


async def connect(ep: dict, **kw):
    return await psycopg.AsyncConnection.connect(dsn(ep), autocommit=True, **kw)


SLOW_SQL = (
    "WITH s AS (SELECT pg_sleep(%s) AS z) "
    "UPDATE t11_cutover SET payload=%s, phase=%s, updated_at=now() "
    "WHERE id=%s AND EXISTS (SELECT 1 FROM s)"
)
FAST_SQL = "UPDATE t11_cutover SET payload=%s, phase=%s, updated_at=now() WHERE id=%s"
INSERT_SQL = (
    "INSERT INTO t11_cutover (id, phase, seq, payload) VALUES (%s,%s,%s,%s) "
    "ON CONFLICT (id) DO UPDATE SET payload=EXCLUDED.payload, phase=EXCLUDED.phase, "
    "updated_at=now()"
)


async def setup(ep: dict, tag: str) -> None:
    async with await connect(ep, application_name=f"t11-setup-{tag}") as c:
        await c.execute(
            "CREATE TABLE IF NOT EXISTS t11_cutover ("
            "id bigint PRIMARY KEY, phase text NOT NULL, seq bigint NOT NULL, "
            "payload text, updated_at timestamptz NOT NULL DEFAULT now())"
        )
        await c.execute(
            "CREATE TABLE IF NOT EXISTS t11_health ("
            "id bigint PRIMARY KEY, n bigint NOT NULL, "
            "updated_at timestamptz NOT NULL DEFAULT now())"
        )
        await c.execute(
            "INSERT INTO t11_health (id,n) VALUES (1,0) ON CONFLICT (id) DO NOTHING"
        )
        # One hot row per loader so concurrent healthy writes do not serialize
        # on a single row lock and the P99 reflects independent small writes.
        for wid in range(LOADERS):
            await c.execute(
                "INSERT INTO t11_health (id,n) VALUES (%s,0) "
                "ON CONFLICT (id) DO NOTHING",
                (1000 + wid,),
            )
        for rid in range(1, ROUNDS + 4):
            await c.execute(INSERT_SQL, (rid, "seed", rid, f"seed-{tag}-{rid}"))
    log(f"setup {tag} ok run={RUN}")


async def backend_state(observer, pid: int) -> str | None:
    cur = await observer.execute(
        "SELECT state FROM pg_stat_activity WHERE pid=%s", (pid,)
    )
    row = await cur.fetchone()
    return None if row is None else row[0]


async def wait_not_active(
    observer, pid: int, deadline_s: float
) -> tuple[float, str | None]:
    """Return (seconds after start until pid leaves active, final state)."""
    t0 = time.monotonic()
    final = None
    while time.monotonic() - t0 < deadline_s:
        final = await backend_state(observer, pid)
        if final != "active":
            return time.monotonic() - t0, final
        await asyncio.sleep(0.005)
    return time.monotonic() - t0, final


async def row_payload(ep_or_conn, rid: int):
    if hasattr(ep_or_conn, "execute"):
        cur = await ep_or_conn.execute(
            "SELECT payload, phase FROM t11_cutover WHERE id=%s", (rid,)
        )
    else:
        c = await connect(ep_or_conn)
        try:
            cur = await c.execute(
                "SELECT payload, phase FROM t11_cutover WHERE id=%s", (rid,)
            )
        finally:
            await c.close()
    return await cur.fetchone()


async def health_loader(ep: dict, tag: str, stop: asyncio.Event, wid: int) -> None:
    """Continuous tiny committed writes; record latency and any error."""
    c = await connect(ep, application_name=f"t11-health-{tag}-{wid}")
    n = 0
    try:
        while not stop.is_set():
            n += 1
            t0 = time.perf_counter()
            try:
                await c.execute(
                    "UPDATE t11_health SET n=n+1, updated_at=now() WHERE id=%s",
                    (1000 + wid,),
                )
                dt = (time.perf_counter() - t0) * 1000.0
                health_lat_ms.append(dt)
            except Exception as ex:  # noqa: BLE001 - probe records everything
                health_errors.append(f"{tag}/w{wid}: {type(ex).__name__}: {ex}")
            if n % 7 == 0:
                await asyncio.sleep(0.002)
    finally:
        await c.close()


@dataclass
class VictimResult:
    rid: int
    side: str
    mode: str
    pid: int | None = None
    outcome: str = "unknown"
    cancel_at_ms: float = 0.0
    release_s: float | None = None
    final_state: str | None = None
    retry_ok: bool = False
    retry_lat_ms: float | None = None
    db_payload: tuple | None = None
    consistent: bool = False
    detail: str = ""


async def run_explicit_round(
    observer_old, observer_new, round_i: int, side: str
) -> VictimResult:
    """Mode A: explicit cancel_safe() on the exact revoked execution."""
    ep_victim = OLD if side == "old" else NEW
    ep_retry = NEW if side == "old" else OLD  # retry lands on the other library
    res = VictimResult(rid=round_i, side=side, mode="explicit")
    rid = 1000 + round_i
    sleep_s = 1.2 if round_i % 3 else 0.9
    cancel_delay = [0.08, 0.25, 0.55, 0.85][round_i % 4]
    cancel_delay = min(cancel_delay, sleep_s - 0.05)

    vconn = await connect(ep_victim, application_name=f"t11-victim-{side}-{round_i}")
    pid_row = await (await vconn.execute("SELECT pg_backend_pid()")).fetchone()
    res.pid = pid_row[0]
    started = time.monotonic()

    async def victim():
        try:
            await vconn.execute(
                SLOW_SQL, (sleep_s, f"oldwrite-{RUN}-{rid}", f"revoked-{round_i}", rid)
            )
            res.outcome = "committed"
        except perr.QueryCanceled:
            res.outcome = "canceled"
        except Exception as ex:  # noqa: BLE001
            res.outcome = f"error:{type(ex).__name__}"
            res.detail = str(ex)[:200]

    vt = asyncio.create_task(victim())
    # Let the statement reach the server and run until the scheduled revoke
    # instant; the early delays cancel long before the sleep finishes, while
    # the late ones intentionally race the completion/commit boundary.
    await asyncio.sleep(cancel_delay)

    # Confirm the victim backend is actually running our slow statement.
    cur = await (observer_old if side == "old" else observer_new).execute(
        "SELECT state, left(query, 60) FROM pg_stat_activity WHERE pid=%s", (res.pid,)
    )
    act = await cur.fetchone()
    if act is None or act[0] != "active":
        res.detail += f" victim-not-active:{act!r}"

    cancel_t = time.monotonic()
    res.cancel_at_ms = (cancel_t - started) * 1000.0
    try:
        await vconn.cancel_safe(timeout=5.0)
    except Exception as ex:  # noqa: BLE001
        res.detail += f" cancel_safe:{type(ex).__name__}:{ex}"[:200]

    # Immediate retry on a NEW connection to the OTHER database, racing the
    # old execution's cancellation completion.
    retry_ep = ep_retry

    async def retry():
        rc = await connect(retry_ep, application_name=f"t11-retry-{side}-{round_i}")
        try:
            t0 = time.perf_counter()
            await rc.execute(
                FAST_SQL, (f"retry-{RUN}-{rid}", f"retried-{round_i}", rid)
            )
            res.retry_lat_ms = (time.perf_counter() - t0) * 1000.0
            res.retry_ok = True
        except Exception as ex:  # noqa: BLE001
            res.detail += f" retry:{type(ex).__name__}:{ex}"[:200]
        finally:
            await rc.close()

    rt = asyncio.create_task(retry())
    try:
        await asyncio.wait_for(vt, timeout=12)
    except asyncio.TimeoutError:
        res.outcome = "victim-timeout"
        vt.cancel()
    await asyncio.wait_for(rt, timeout=12)

    release_s, final_state = await wait_not_active(
        observer_old if side == "old" else observer_new, res.pid, RELEASE_LIMIT_S + 0.5
    )
    res.release_s = release_s
    res.final_state = final_state

    # The victim connection must still be usable after the cancellation.
    try:
        await vconn.execute("SELECT 1")
        res.detail += " vconn-usable"
    except Exception as ex:  # noqa: BLE001
        res.detail += f" vconn-unusable:{type(ex).__name__}"[:120]
    await vconn.close()

    await asyncio.sleep(0.02)
    res.db_payload = await row_payload(ep_victim, rid)
    payload = res.db_payload[0] if res.db_payload else None
    if res.outcome == "committed":
        res.consistent = payload == f"oldwrite-{RUN}-{rid}"
    elif res.outcome == "canceled":
        res.consistent = payload in (None, f"seed-{side}-{rid}") or (
            isinstance(payload, str) and payload.startswith("seed-")
        )
    else:
        res.consistent = False

    # Retry row must be committed on the other side.
    retry_row = await row_payload(retry_ep, rid)
    if not (retry_row and retry_row[0] == f"retry-{RUN}-{rid}"):
        res.retry_ok = False
        res.detail += f" retry-row-missing:{retry_row!r}"

    return res


async def run_taskcancel_round(
    observer_old, observer_new, round_i: int
) -> VictimResult:
    """Mode B: the user revokes by cancelling the awaiting asyncio task."""
    side = "old" if round_i % 2 == 0 else "new"
    ep = OLD if side == "old" else NEW
    observer = observer_old if side == "old" else observer_new
    res = VictimResult(rid=5000 + round_i, side=side, mode="task-cancel")
    rid = res.rid
    c = await connect(ep, application_name=f"t11-task-{side}-{round_i}")
    res.pid = (await (await c.execute("SELECT pg_backend_pid()")).fetchone())[0]

    async def slow():
        await c.execute(
            SLOW_SQL, (1.5, f"taskwrite-{RUN}-{rid}", f"task-{round_i}", rid)
        )

    t = asyncio.create_task(slow())
    await asyncio.sleep(0.25)
    t.cancel()
    try:
        await t
    except asyncio.CancelledError:
        res.outcome = "task-cancelled"
    except Exception as ex:  # noqa: BLE001
        res.outcome = f"error:{type(ex).__name__}"
        res.detail = str(ex)[:160]
    res.release_s, res.final_state = await wait_not_active(
        observer, res.pid, RELEASE_LIMIT_S + 0.5
    )

    # Reuse the same connection for a fresh write: no stale cancel result may
    # be attached to the new execution.
    try:
        await asyncio.wait_for(
            c.execute(FAST_SQL, (f"reuse-{RUN}-{rid}", f"reuse-{round_i}", rid)),
            timeout=8.0,
        )
        res.retry_ok = True
        res.retry_lat_ms = 0.0
        res.outcome = res.outcome or "task-cancelled"
    except asyncio.TimeoutError:
        res.detail += " reuse-same-conn-timeout(generation desync?)"
    except Exception as ex:  # noqa: BLE001
        res.detail += f" reuse-failed:{type(ex).__name__}:{ex}"[:180]
        # Connection may have been discarded by psycopg; that is acceptable
        # only if a brand-new connection can still write.
        try:
            c2 = await connect(ep, application_name=f"t11-task-retry-{round_i}")
            await c2.execute(FAST_SQL, (f"reuse2-{RUN}-{rid}", f"reuse-{round_i}", rid))
            await c2.close()
            res.retry_ok = True
        except Exception as ex2:  # noqa: BLE001
            res.detail += f" reuse2-failed:{type(ex2).__name__}"[:160]
    await c.close()

    res.db_payload = await row_payload(ep, rid)
    payload = res.db_payload[0] if res.db_payload else None
    res.consistent = res.retry_ok and (
        payload in (f"reuse-{RUN}-{rid}", f"reuse2-{RUN}-{rid}")
        or (isinstance(payload, str) and payload.startswith(("seed-", "taskwrite-")))
    )
    return res


async def run_pool_round(observer_old, observer_new, round_i: int) -> VictimResult:
    """Mode C: cancellation through a small pool with immediate reuse."""
    side = "new" if round_i % 2 == 0 else "old"
    ep = NEW if side == "new" else OLD
    observer = observer_new if side == "new" else observer_old
    res = VictimResult(rid=9000 + round_i, side=side, mode="pool")
    rid = res.rid
    pool = AsyncConnectionPool(
        dsn(ep),
        min_size=1,
        max_size=3,
        open=False,
        kwargs={"application_name": f"t11-pool-{side}", "autocommit": True},
    )
    await pool.open()
    try:
        async with pool.connection() as c:
            res.pid = (await (await c.execute("SELECT pg_backend_pid()")).fetchone())[0]

            async def slow():
                await c.execute(
                    SLOW_SQL, (1.0, f"poolwrite-{RUN}-{rid}", f"pool-{round_i}", rid)
                )

            vt = asyncio.create_task(slow())
            await asyncio.sleep(0.2)
            await c.cancel_safe(timeout=5.0)
            try:
                await vt
                res.outcome = "committed"
            except perr.QueryCanceled:
                res.outcome = "canceled"
            except Exception as ex:  # noqa: BLE001
                res.outcome = f"error:{type(ex).__name__}"
                res.detail = str(ex)[:160]
            # Check the victim's own outcome against the row BEFORE the pooled
            # retry overwrites the same business key.
            victim_row = await c.execute(
                "SELECT payload FROM t11_cutover WHERE id=%s", (rid,)
            )
            res.db_payload = await victim_row.fetchone()

        # Connection returned to the pool after the cancelled execution; borrow
        # it (or another) and run an unrelated fast write.
        async with pool.connection() as c2:
            t0 = time.perf_counter()
            await c2.execute(
                FAST_SQL, (f"poolretry-{RUN}-{rid}", f"poolretry-{round_i}", rid)
            )
            res.retry_lat_ms = (time.perf_counter() - t0) * 1000.0
            res.retry_ok = True
            retry_row = await c2.execute(
                "SELECT payload FROM t11_cutover WHERE id=%s", (rid,)
            )
            retry_payload = (await retry_row.fetchone())[0]
            if retry_payload != f"poolretry-{RUN}-{rid}":
                res.retry_ok = False
                res.detail += f" pool-retry-row:{retry_payload!r}"
        res.release_s, res.final_state = await wait_not_active(
            observer, res.pid, RELEASE_LIMIT_S + 0.5
        )
        payload = res.db_payload[0] if res.db_payload else None
        if res.outcome == "committed":
            res.consistent = payload == f"poolwrite-{RUN}-{rid}"
        elif res.outcome == "canceled":
            res.consistent = payload in (None, f"seed-{side}-{rid}") or (
                isinstance(payload, str) and payload.startswith("seed-")
            )
        else:
            res.consistent = False
    finally:
        await pool.close()
    return res


async def run_close_round(observer_old, observer_new, round_i: int) -> VictimResult:
    """Mode D: release a connection while its slow write is still active.

    Exercises the cancel-on-close generation boundary: closing the old endpoint
    best-effort cancels the in-flight operation before tearing down the socket,
    so the old backend leaves active within 1s even though nobody drains the
    write; a fresh connection keeps committing.
    """
    side = "old" if round_i % 2 == 0 else "new"
    ep = OLD if side == "old" else NEW
    observer = observer_old if side == "old" else observer_new
    res = VictimResult(rid=7000 + round_i, side=side, mode="close-release")
    rid = res.rid
    c = await connect(ep, application_name=f"t11-close-{side}-{round_i}")
    res.pid = (await (await c.execute("SELECT pg_backend_pid()")).fetchone())[0]

    async def slow():
        await c.execute(
            SLOW_SQL, (2.0, f"closewrite-{RUN}-{rid}", f"close-{round_i}", rid)
        )

    task = asyncio.create_task(slow())
    await asyncio.sleep(0.3)
    await c.close()
    try:
        await asyncio.wait_for(task, timeout=8)
        res.outcome = "released"
    except asyncio.CancelledError:
        res.outcome = "task-cancelled"
    except (perr.QueryCanceled, psycopg.OperationalError) as ex:
        # The in-flight execution is terminated by the cancel/close teardown.
        res.outcome = "released-by-close"
        res.detail = type(ex).__name__
    except Exception as ex:  # noqa: BLE001
        res.outcome = f"error:{type(ex).__name__}"
        res.detail = str(ex)[:160]

    res.release_s, res.final_state = await wait_not_active(
        observer, res.pid, RELEASE_LIMIT_S + 0.5
    )

    try:
        c2 = await connect(ep, application_name=f"t11-close-retry-{round_i}")
        await c2.execute(
            FAST_SQL, (f"closeretry-{RUN}-{rid}", f"close-retry-{round_i}", rid)
        )
        await c2.close()
        res.retry_ok = True
    except Exception as ex:  # noqa: BLE001
        res.detail += f" close-retry:{type(ex).__name__}:{ex}"[:160]

    res.db_payload = await row_payload(ep, rid)
    payload = res.db_payload[0] if res.db_payload else None
    res.consistent = res.retry_ok and payload == f"closeretry-{RUN}-{rid}"
    return res


def evaluate(res: VictimResult) -> None:
    round_reports.append(res.__dict__.copy())
    tag = f"r{res.rid}/{res.side}/{res.mode}/pid={res.pid}"
    if res.detail:
        log(f"  detail {tag}: {res.detail}")
    if res.release_s is not None and res.release_s > RELEASE_LIMIT_S:
        failures.append(
            f"[{tag}] old-side active occupancy release {res.release_s:.3f}s > 1.0s "
            f"(final={res.final_state})"
        )
    if not res.retry_ok:
        failures.append(f"[{tag}] retry/unrelated write did not commit")
    if not res.consistent:
        failures.append(
            f"[{tag}] outcome {res.outcome!r} inconsistent with DB "
            f"payload {res.db_payload!r}"
        )
    if res.outcome.startswith("error:") or res.outcome == "victim-timeout":
        failures.append(f"[{tag}] victim ended abnormally: {res.outcome} {res.detail}")
    log(
        f"  {tag}: outcome={res.outcome} release={res.release_s:.3f}s "
        f"retry_ok={res.retry_ok} retry_ms={res.retry_lat_ms} "
        f"consistent={res.consistent} "
        f"payload={res.db_payload[0] if res.db_payload else None!r}"
    )


async def main() -> int:
    t_start = time.monotonic()
    await setup(OLD, "old")
    await setup(NEW, "new")

    obs_old = await connect(OLD, application_name="t11-observer-old")
    obs_new = await connect(NEW, application_name="t11-observer-new")

    stop = asyncio.Event()
    loaders = []
    for i in range(LOADERS):
        loaders.append(asyncio.create_task(health_loader(OLD, "old", stop, i)))
        loaders.append(asyncio.create_task(health_loader(NEW, "new", stop, i)))

    # Let the health load ramp and collect a baseline latency sample.
    await asyncio.sleep(min(LOAD_SECONDS, 6.0))

    modes = {
        "all": ["explicit", "task", "pool", "close"],
        "explicit": ["explicit"],
        "task": ["task"],
        "pool": ["pool"],
        "close": ["close"],
    }[MODE]
    try:
        for i in range(1, ROUNDS + 1):
            side = "old" if i % 2 == 1 else "new"
            if "explicit" in modes:
                evaluate(await run_explicit_round(obs_old, obs_new, i, side))
            if "task" in modes and i % 2 == 0:
                evaluate(await run_taskcancel_round(obs_old, obs_new, i))
            if "pool" in modes and i % 3 == 0:
                evaluate(await run_pool_round(obs_old, obs_new, i))
            if "close" in modes and i % 5 == 0:
                evaluate(await run_close_round(obs_old, obs_new, i))
            # Keep the background load running; small stagger to overlap rounds.
            await asyncio.sleep(0.05)
        # Continue health load for the remaining window to measure P99 under
        # the full cancel/retry churn.
        remaining = max(0.0, LOAD_SECONDS - (time.monotonic() - t_start))
        if remaining:
            await asyncio.sleep(min(remaining, 25.0))
    finally:
        stop.set()
        await asyncio.gather(*loaders, return_exceptions=True)
        await obs_old.close()
        await obs_new.close()

    lat = sorted(health_lat_ms)
    p99 = lat[min(len(lat) - 1, int(round(0.99 * (len(lat) - 1))))] if lat else None
    p50 = statistics.median(lat) if lat else None
    log(
        f"health samples={len(lat)} p50={p50:.3f}ms p99={p99:.3f}ms "
        f"limit={P99_LIMIT_MS}ms errors={len(health_errors)} "
        f"elapsed={time.monotonic() - t_start:.1f}s"
    )
    if health_errors:
        failures.append(
            f"health writers had {len(health_errors)} errors: "
            + " | ".join(health_errors[:5])
        )
    if p99 is not None and p99 > P99_LIMIT_MS:
        failures.append(f"health P99 {p99:.2f}ms > {P99_LIMIT_MS}ms")

    # DB-side final accounting: no leftover t11 slow statements in pg_stat_activity.
    for tag, obs in (("old", obs_old), ("new", obs_new)):
        pass
    for tag, ep in (("old", OLD), ("new", NEW)):
        c = await connect(ep, application_name="t11-audit")
        try:
            cur = await c.execute(
                "SELECT pid, state, left(query,80) FROM pg_stat_activity "
                "WHERE query LIKE '%t11_cutover%' AND state='active' "
                "AND query NOT LIKE '%pg_stat_activity%'"
            )
            leftovers = await cur.fetchall()
            if leftovers:
                failures.append(
                    f"[{tag}] leftover active t11 statements: {leftovers[:5]}"
                )
            cur = await c.execute("SELECT count(*) FROM t11_health")
            health_rows = (await cur.fetchone())[0]
            log(
                f"audit {tag} health rows={health_rows} "
                f"leftover_active={len(leftovers)}"
            )
        finally:
            await c.close()

    result = dict(
        run=RUN,
        rounds=len(round_reports),
        samples=len(lat),
        p50_ms=p50,
        p99_ms=p99,
        health_errors=len(health_errors),
        failures=failures,
        reports=round_reports,
    )
    print("T11_RESULT " + json.dumps(result, ensure_ascii=False), flush=True)
    if failures:
        log(f"SCENARIO FAILED with {len(failures)} violation(s)")
        return 1
    log("SCENARIO PASSED")
    return 0


if __name__ == "__main__":
    try:
        rc = asyncio.run(main())
    except Exception as ex:  # noqa: BLE001
        print(
            "T11_RESULT "
            + json.dumps(
                {"run": RUN, "fatal": f"{type(ex).__name__}: {ex}"}, ensure_ascii=False
            ),
            flush=True,
        )
        raise
    sys.exit(rc)
