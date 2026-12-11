"""R001 incident service: a real Waitress data plane plus an admin plane.

The data plane is the Waitress process whose ``ThreadedTaskDispatcher`` is
resized at runtime (the night-time thread reduction / restoration).  The
admin plane is a second Waitress listener in the SAME PID with a tiny pool;
it provides the operational control surface (resize, state sampling, upload
gates and the live hot-fix) so recovery is not blocked behind the jammed
data queue.

The parent drill launches this file as a subprocess, once with the pristine
seed ``task.py`` (package overlay) and once with the patched ``/work/src``.
"""
import argparse
import hashlib
import json
import os
import sys
import threading
import time
import traceback
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)


class Recorder:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.fh = open(path, "a", encoding="utf-8", buffering=1) if path else None

    def event(self, kind, **payload):
        record = {"wall": round(time.time(), 6), "mono": round(time.monotonic(), 6),
                  "pid": os.getpid(), "kind": kind, **payload}
        line = json.dumps(record, ensure_ascii=False, default=str)
        if self.fh is not None:
            with self.lock:
                self.fh.write(line + "\n")
        return record


class Registry:
    def __init__(self, rec):
        self.rec = rec
        self.lock = threading.Lock()
        self.tickets = {}
        self.uploads = {}


def json_response(start_response, payload, status="200 OK"):
    body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
    start_response(status, [
        ("Content-Type", "application/json; charset=utf-8"),
        ("Content-Length", str(len(body))),
    ])
    return [body]


def queue_ticket(task):
    """Best-effort ticket id for a queued dispatcher entry (HTTPChannel)."""
    ticket = getattr(task, "ticket", None)
    if ticket:
        return ticket
    requests = getattr(task, "requests", None)
    if requests:
        req = requests[0]
        query = getattr(req, "query", "") or ""
        try:
            values = parse_qs(query)
            if "ticket" in values:
                return values["ticket"][0]
            if "id" in values:
                return "upload-" + values["id"][0]
        except Exception:
            pass
        return getattr(req, "path", "?")
    return None


def dispatcher_snapshot(d, frames=False):
    with d.lock:
        snap = {
            "queue": len(d.queue),
            "queue_ids": [queue_ticket(t) for t in list(d.queue)[:40]],
            "threads": sorted(d.threads),
            "thread_count": len(d.threads),
            "stop_count": d.stop_count,
            "active_count": d.active_count,
            "target_threads": getattr(d, "target_threads", None),
            "cls": type(d).__name__,
        }
        if frames:
            stacks = []
            for thread_id, frame in sys._current_frames().items():
                name = ""
                for thread in threading.enumerate():
                    if thread.ident == thread_id:
                        name = thread.name
                        break
                if name.startswith("waitress-") or "r001" in name:
                    stacks.append({
                        "thread": name,
                        "stack": "".join(traceback.format_stack(frame)[-6:]),
                    })
            snap["frames"] = stacks
    return snap


def build_data_app(reg, holder, rec):
    def app(environ, start_response):
        # WSGI separates path and query string; do not parse PATH_INFO as a URL.
        path = environ.get("PATH_INFO") or urlparse(environ.get("REQUEST_URI", "/")).path
        query = parse_qs(environ.get("QUERY_STRING", ""))

        if path == "/health":
            snap = dispatcher_snapshot(holder["d"]) if holder.get("d") else {}
            return json_response(start_response, {
                "ok": True, "pid": os.getpid(), "plane": "data",
                "ts": time.time(), "queue": snap.get("queue"),
                "thread_count": snap.get("thread_count"),
            })

        if path == "/short":
            ticket = query.get("ticket", [f"auto-{time.time_ns()}"])[0]
            work_ms = float(query.get("work_ms", ["2"])[0])
            work_ms = max(0.0, min(work_ms, 500.0))
            with reg.lock:
                record = reg.tickets.setdefault(ticket, {
                    "service_count": 0, "starts": [], "ends": [], "threads": []})
                record["service_count"] += 1
                record["starts"].append(time.monotonic())
                record["threads"].append(threading.get_ident())
                count = record["service_count"]
            rec.event("ticket_service_start", ticket=ticket, count=count,
                      thread=threading.get_ident(), work_ms=work_ms)
            time.sleep(work_ms / 1000.0)
            with reg.lock:
                record = reg.tickets[ticket]
                record["ends"].append(time.monotonic())
            rec.event("ticket_service_end", ticket=ticket, count=count)
            return json_response(start_response, {
                "ticket": ticket, "pid": os.getpid(),
                "service_count": count, "work_ms": work_ms,
            })

        if path == "/upload":
            upload_id = query.get("id", [f"up-{time.time_ns()}"])[0]
            with reg.lock:
                upload = reg.uploads.setdefault(upload_id, {
                    "gate": threading.Event(), "entered": None,
                    "body_bytes": 0, "sha256": None, "finished": None})
            upload["entered"] = time.monotonic()
            rec.event("upload_enter", id=upload_id, pid=os.getpid())
            digest = hashlib.sha256()
            total = 0
            stream = environ["wsgi.input"]
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                digest.update(chunk)
                total += len(chunk)
            upload["body_bytes"] = total
            upload["sha256"] = digest.hexdigest()
            rec.event("upload_body", id=upload_id, bytes=total, sha256=digest.hexdigest())
            upload["gate"].wait(timeout=180)
            upload["finished"] = time.monotonic()
            rec.event("upload_done", id=upload_id, bytes=total, sha256=digest.hexdigest())
            return json_response(start_response, {
                "id": upload_id, "pid": os.getpid(),
                "bytes": total, "sha256": digest.hexdigest()})

        return json_response(start_response, {"error": "not found", "path": path},
                             status="404 Not Found")

    return app


def build_ctl_app(reg, holder, rec, mode):
    def app(environ, start_response):
        # WSGI separates path and query string; do not parse PATH_INFO as a URL.
        path = environ.get("PATH_INFO") or urlparse(environ.get("REQUEST_URI", "/")).path
        query = parse_qs(environ.get("QUERY_STRING", ""))
        d = holder.get("d")

        if path in ("/ctl/ready", "/ctl/health"):
            return json_response(start_response, {"ready": True, "pid": os.getpid(),
                                                 "mode": mode, "cls": type(d).__name__})

        if path == "/ctl/state":
            snap = dispatcher_snapshot(d, frames=query.get("frames", ["0"])[0] == "1")
            with reg.lock:
                tickets = {k: {"service_count": v["service_count"]}
                           for k, v in reg.tickets.items()}
                uploads = {k: {"bytes": v["body_bytes"], "sha256": v["sha256"],
                               "finished": v["finished"] is not None,
                               "gate_set": v["gate"].is_set()}
                           for k, v in reg.uploads.items()}
            snap["tickets"] = tickets
            snap["uploads"] = uploads
            return json_response(start_response, snap)

        if path == "/ctl/resize":
            count = int(query.get("n", ["1"])[0])
            d.set_thread_count(count)
            snap = dispatcher_snapshot(d)
            rec.event("resize", n=count, snapshot=snap)
            return json_response(start_response, {"ok": True, "requested": count,
                                                 "snapshot": snap})

        if path == "/ctl/upload/release":
            upload_id = query.get("id", [None])[0]
            with reg.lock:
                targets = list(reg.uploads.items()) if upload_id in (None, "all") \
                    else [(upload_id, reg.uploads.get(upload_id))]
            released = []
            for uid, upload in targets:
                if upload is not None:
                    upload["gate"].set()
                    released.append(uid)
            rec.event("upload_release", ids=released)
            return json_response(start_response, {"ok": True, "released": released})

        if path == "/ctl/hotfix":
            target = int(query.get("target", ["8"])[0])
            import hotfix_dispatcher
            info = hotfix_dispatcher.apply_live_hotfix(d, target)
            rec.event("live_hotfix", target=target, cls=type(d).__name__, snapshot=info)
            return json_response(start_response, {
                "ok": True, "pid": os.getpid(), "cls": type(d).__name__,
                "snapshot": info})

        return json_response(start_response, {"error": "unknown ctl route", "path": path},
                             status="404 Not Found")

    return app


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-port", type=int, default=18080)
    parser.add_argument("--ctl-port", type=int, default=18081)
    parser.add_argument("--threads", type=int, default=8)
    parser.add_argument("--mode", default="unknown")
    parser.add_argument("--events", default=None)
    parser.add_argument("--ready-file", default=None)
    args = parser.parse_args()

    rec = Recorder(args.events)
    reg = Registry(rec)
    holder = {}

    from waitress.task import ThreadedTaskDispatcher
    dispatcher = ThreadedTaskDispatcher()
    dispatcher.set_thread_count(args.threads)
    holder["d"] = dispatcher

    from waitress.server import create_server
    data_server = create_server(
        build_data_app(reg, holder, rec),
        listen=[f"127.0.0.1:{args.data_port}"],
        threads=args.threads, _dispatcher=dispatcher)
    ctl_server = create_server(
        build_ctl_app(reg, holder, rec, args.mode),
        listen=[f"127.0.0.1:{args.ctl_port}"],
        threads=2)

    threading.Thread(target=data_server.run, name="r001-data-loop", daemon=True).start()
    threading.Thread(target=ctl_server.run, name="r001-ctl-loop", daemon=True).start()

    ready = {"pid": os.getpid(), "mode": args.mode,
             "data_port": data_server.effective_port,
             "ctl_port": ctl_server.effective_port}
    if args.ready_file:
        with open(args.ready_file, "w", encoding="utf-8") as fh:
            json.dump(ready, fh)
    rec.event("server_ready", **ready)
    print("R001_SERVER_READY " + json.dumps(ready), flush=True)

    threading.Event().wait()


if __name__ == "__main__":
    main()
