import os, re, sys, time, tracemalloc
sys.path.insert(0, "/work/lib")
import psycopg
from sqlalchemy import create_engine, text

OLD_HOST = os.environ["LAB_OLD_HOST"]; PORT = os.environ.get("LAB_OLD_PORT", "5432")
DSN = f"host={OLD_HOST} port={PORT} user=lab password=lab dbname=lab"
URL = f"postgresql+psycopg://lab:lab@{OLD_HOST}:{PORT}/lab"

def main():
    print("== connect ==")
    eng = create_engine(URL)
    with eng.begin() as c:
        c.execute(text("drop table if exists mech_items"))
        c.execute(text("create table mech_items (id bigint primary key, sort_key bigint not null, payload text)"))
        c.execute(text("insert into mech_items(id,sort_key,payload) select g, (g*7)%16, 'p'||g from generate_series(1,2000) g"))
        sid = c.execute(text("select system_identifier from pg_control_system()")).scalar()
        oid = c.execute(text("select oid from pg_database where datname=current_database()")).scalar()
    print("db identity", sid, oid)

    print("== keeper exports snapshot ==")
    keeper = psycopg.connect(DSN)
    kc = keeper.cursor()
    kc.execute("BEGIN ISOLATION LEVEL REPEATABLE READ")
    kc.execute("SELECT pg_export_snapshot()")
    snap = kc.fetchone()[0]
    print("snapshot id:", snap, "format ok:", bool(re.fullmatch(r"[0-9A-Fa-f-]+", snap)))
    kc.execute("select count(*) from mech_items")
    print("keeper sees count", kc.fetchone()[0])

    print("== concurrent mutation after snapshot ==")
    with eng.begin() as c:
        c.execute(text("insert into mech_items(id,sort_key,payload) select g,(g*7)%16,'p'||g from generate_series(2001,4000) g"))
        c.execute(text("delete from mech_items where id in (1,2,3)"))
    with eng.connect() as c:
        live = c.execute(text("select count(*) from mech_items")).scalar()
    print("live (read committed) count:", live, "(expect 3997)")

    print("== SQLAlchemy reader imports snapshot ==")
    eng2 = create_engine(URL)
    with eng2.connect().execution_options(isolation_level="REPEATABLE READ") as conn:
        conn.execute(text(f"SET TRANSACTION SNAPSHOT '{snap}'"))
        row = conn.execute(text("select count(*), min(id), max(id), pg_current_snapshot()::text from mech_items")).one()
        print("pinned reader:", row[0], row[1], row[2], row[3], "(expect 2000 1 2000)")

        print("== SQLAlchemy yield_per server-side cursor ==")
        stmt = text("select id, sort_key from mech_items order by sort_key asc, id asc").execution_options(stream_results=True)
        res = conn.execute(stmt).yield_per(300)
        cur = res.cursor
        print("dbapi cursor type:", type(cur).__module__ + "." + type(cur).__name__, "name:", getattr(cur, "name", None))
        total = 0; batches = 0; first_keys = []
        tracemalloc.start()
        t0 = time.monotonic()
        for batch in res.partitions(300):
            batches += 1
            total += len(batch)
            if batches <= 2:
                first_keys.append([(r[0], r[1]) for r in batch[:3]])
        cur_peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        dt = time.monotonic() - t0
        print("streamed rows:", total, "batches:", batches, "seconds:", round(dt, 3))
        print("first batch sample:", first_keys)
        print("tracemalloc peak bytes:", cur_peak, "= MiB", round(cur_peak / 1048576, 3))
        res.close()

    print("== resume via fresh SQLAlchemy conn importing same snapshot, keyset ==")
    with eng2.connect().execution_options(isolation_level="REPEATABLE READ") as conn:
        conn.execute(text(f"SET TRANSACTION SNAPSHOT '{snap}'"))
        last_sk, last_id = 15, 1999  # pick an arbitrary boundary within view (sort_key of id1999: (1999*7)%16)
        print("boundary row sort_key for id1999 =", (1999*7) % 16)
        rows = conn.execute(text(
            "select id, sort_key from mech_items where (sort_key, id) > (:sk,:id) "
            "order by sort_key asc, id asc limit 10"), {"sk": (1999*7)%16, "id": 1999}).all()
        print("keyset after (sk=(1999*7)%16=?", (1999*7)%16, "id=1999):", rows[:5], "... n=", len(rows))

    keeper.close()
    eng.dispose(); eng2.dispose()
    print("PROBE_OK")

if __name__ == "__main__":
    main()
