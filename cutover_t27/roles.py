"""Subprocess / peer-container roles for the T27 drill.

``shutdown-marker`` claims a few messages on the OLD side and exits without
acking: Kombu's QoS finalizer then runs ``restore_unacked_once`` and puts the
claimed copies back, exercising the "old side returns its claimed messages on
recovery" path with the shutdown lease fence.

``load-peer`` is the optional second lab client (``lab.py --peers 2``): it
continuously dual-publishes to the dedicated load queues so an independent
container keeps parallel write pressure during the orchestrated cutover.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

from .config import Config, WORKSPACE


def _bootstrap_path() -> None:
    if str(WORKSPACE) not in sys.path:
        sys.path.insert(0, str(WORKSPACE))


def shutdown_marker(run_id: str, count: int = 3) -> int:
    _bootstrap_path()
    from kombu import Connection
    from .config import Config

    cfg = Config(run_id=run_id)
    # Dedicated unacked namespace so the main drill's sweepers never touch
    # the marker claims: the only restore here is the process-exit QoS
    # Finalize, which must carry reason='shutdown'.
    options = cfg.transport_options()
    options.update({
        "unacked_key": f"{cfg.unacked_key}:marker",
        "unacked_index_key": f"{cfg.unacked_index_key}:marker",
        "unacked_mutex_key": f"{cfg.unacked_mutex_key}:marker",
    })
    conn = Connection(cfg.old_url, transport_options=options)
    sq = conn.SimpleQueue(cfg.marker_queue)
    try:
        for i in range(count):
            biz = f"{run_id}-M-{i:04d}"
            sq.put(
                {"biz_id": biz, "kind": "marker", "at": time.time()},
                serializer="json",
                message_id=biz,
                headers={"biz_id": biz, "kind": "marker"},
            )
        tags = []
        for _ in range(count):
            msg = sq.get(block=True, timeout=10)
            tags.append(msg.delivery_tag)
            # Deliberately do NOT ack: process exit triggers the QoS restore.
        print(json.dumps({"role": "shutdown-marker", "run_id": run_id,
                          "claimed_tags": tags, "queue": cfg.marker_queue}))
    finally:
        # Do not close/ack in a way that restores early; just drop references
        # and exit so the multiprocessing Finalize performs restore_unacked.
        sys.stdout.flush()
    return 0


def load_peer(run_id: str, peer: int, seconds: float) -> int:
    _bootstrap_path()
    from kombu import Connection, Producer

    cfg = Config(run_id=run_id)
    evidence_path = cfg.run_dir / f"publish-load-{peer}.jsonl"
    cfg.run_dir.mkdir(parents=True, exist_ok=True)
    old_conn = Connection(cfg.old_url, transport_options=cfg.transport_options())
    new_conn = Connection(cfg.new_url, transport_options=cfg.transport_options())
    old_prod = Producer(old_conn)
    new_prod = Producer(new_conn)
    deadline = time.monotonic() + seconds
    i = 0
    failures = 0
    with open(evidence_path, "a", encoding="utf-8") as fh:
        while time.monotonic() < deadline:
            biz = f"{run_id}-L{peer}-{i:05d}"
            row = {"ts": time.time(), "peer": peer, "biz_id": biz}
            for side, prod, queue in (
                    ("old", old_prod, cfg.old_load_queue),
                    ("new", new_prod, cfg.new_load_queue)):
                started = time.time()
                try:
                    prod.publish(
                        {"biz_id": biz, "kind": "load", "i": i},
                        serializer="json", exchange="", routing_key=queue,
                        message_id=biz, headers={"biz_id": biz, "kind": "load"})
                    row[side] = {"ok": True,
                                 "ms": round((time.time() - started) * 1000, 3)}
                except Exception as exc:  # noqa: BLE001
                    failures += 1
                    row[side] = {"ok": False, "error": repr(exc)}
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
            fh.flush()
            i += 1
            time.sleep(0.05)
    print(json.dumps({"role": "load-peer", "peer": peer, "published": i,
                      "failures": failures, "evidence": str(evidence_path)}))
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=["shutdown-marker", "load-peer"])
    parser.add_argument("--run-id", default=os.environ.get("T27_RUN_ID")
                        or os.environ.get("LAB_EXPERIMENT"))
    parser.add_argument("--count", type=int, default=3)
    parser.add_argument("--peer", type=int, default=int(os.environ.get("LAB_PEER", "1")))
    parser.add_argument("--seconds", type=float, default=60.0)
    args = parser.parse_args(argv)
    if not args.run_id:
        parser.error("--run-id required (or T27_RUN_ID/LAB_EXPERIMENT)")
    if args.role == "shutdown-marker":
        return shutdown_marker(args.run_id, args.count)
    return load_peer(args.run_id, args.peer, args.seconds)


if __name__ == "__main__":
    raise SystemExit(main())
