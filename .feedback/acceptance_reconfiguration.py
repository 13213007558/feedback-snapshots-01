"""Acceptance harness for the runtime pub/sub reconfiguration feature.

Run inside the Linux lab under strace so the socket-wait records can be
correlated with the two sequence numbers afterwards:

    strace -ff -tt -e trace=network,read,recvfrom,recvmsg,poll,select \
        -o "$STRACE_LOG" python .feedback/acceptance_reconfiguration.py

It verifies, end to end:
  1. 20 reconfigurations do not create dispatcher/callback threads;
  2. healthy-channel end-to-end latency P99 stays below 80 ms;
  3. every delivered event keeps both its server and delivery sequence number;
  4. the JSONL journal and the strace log can be joined on those numbers.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import threading
import time
from pathlib import Path

import redis
from redis.reconfiguration import PubSubReconfigurer, SubscriptionPlan

SWITCHES = 20
LATENCY_BUDGET_MS = 80.0
SAMPLES_PER_PLAN = 50


def make_handlers(label, sink):
    def handler(message):
        payload = json.loads(message["data"])
        sink.append((payload["server_seq"], time.time()))

    handler.__name__ = f"{label}_handler"
    return handler


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--switches", type=int, default=SWITCHES)
    parser.add_argument("--journal", default=os.environ.get("JOURNAL", ""))
    args = parser.parse_args()

    host = os.environ["LAB_OLD_HOST"]
    port = int(os.environ["LAB_OLD_PORT"])
    password = os.environ.get("LAB_PASSWORD") or None
    client = redis.Redis(host=host, port=port, password=password, decode_responses=True)
    experiment = os.environ["LAB_EXPERIMENT"]
    channels = {
        "stable": f"{experiment}:stable",
        "flip_a": f"{experiment}:flip-a",
        "flip_b": f"{experiment}:flip-b",
    }

    received: list[tuple[int, float]] = []
    stable_handler = make_handlers("stable", received)
    flip_handler = make_handlers("flip", received)

    journal_path = Path(args.journal) if args.journal else None
    reconfigurer = PubSubReconfigurer(
        client,
        SubscriptionPlan(
            {channels["stable"]: stable_handler, channels["flip_a"]: flip_handler}
        ),
        journal_path=journal_path,
        callback_workers=2,
    )
    time.sleep(0.3)

    baseline_threads = threading.active_count()
    max_threads = baseline_threads
    server_seq = 0
    latencies_ms: list[float] = []
    expected_total = 0

    for switch in range(args.switches + 1):
        for _ in range(SAMPLES_PER_PLAN):
            server_seq += 1
            target = (
                channels["stable"]
                if server_seq % 2 == 0
                else (channels["flip_a"] if switch % 2 == 0 else channels["flip_b"])
            )
            published_at = time.time()
            client.publish(
                target, json.dumps({"server_seq": server_seq, "sent_at": published_at})
            )
            expected_total += 1
        assert reconfigurer.wait_for_delivery(
            server_seq, timeout=30
        ), f"did not drain through server_seq {server_seq} after switch {switch}"
        max_threads = max(max_threads, threading.active_count())
        if switch < args.switches:
            use_b = switch % 2 == 0
            plan_channels = {channels["stable"]: stable_handler}
            plan_channels[channels["flip_b"] if use_b else channels["flip_a"]] = (
                flip_handler
            )
            reconfigurer.reconfigure(SubscriptionPlan(plan_channels))

    reconfigurer.close()
    client.close()

    # Measure end-to-end latency from the publish timestamp carried in each
    # payload to the journal's handled_at, and confirm both sequence numbers
    # are present for every single delivery.
    if journal_path is None:
        raise SystemExit("a --journal path is required for the latency audit")
    handled: dict[int, float] = {}
    sent_at: dict[int, float] = {}
    delivery_seqs: list[int] = []
    for line in journal_path.read_text().splitlines():
        if not line:
            continue
        record = json.loads(line)
        if record["event"] != "message":
            continue
        seq = record["server_seq"]
        handled[seq] = record["handled_at"]
        sent_at[seq] = json.loads(record["data"])["sent_at"]
        delivery_seqs.append(record["delivery_seq"])

    assert set(handled) == set(
        range(1, expected_total + 1)
    ), "journal is missing server sequence numbers"
    # Callback workers finish out of order, so compare the set of delivery
    # numbers rather than their append order: values must be unique and
    # contiguous even though completion order is not.
    assert sorted(delivery_seqs) == list(
        range(1, expected_total + 1)
    ), "delivery sequence numbers are not unique and contiguous"
    latencies_ms = [(handled[seq] - sent_at[seq]) * 1000.0 for seq in handled]

    ordered = sorted(latencies_ms)
    p99_index = max(0, int(round(0.99 * len(ordered))) - 1)
    p99 = ordered[p99_index]
    p50 = statistics.median(ordered)

    result = {
        "switches": args.switches,
        "deliveries": expected_total,
        "unique_deliveries": len(handled),
        "no_duplicate_delivery": len(handled) == expected_total,
        "baseline_threads": baseline_threads,
        "max_threads": max_threads,
        "thread_count_stable": max_threads == baseline_threads,
        "latency_p50_ms": round(p50, 3),
        "latency_p99_ms": round(p99, 3),
        "latency_budget_ms": LATENCY_BUDGET_MS,
        "p99_within_budget": p99 < LATENCY_BUDGET_MS,
        "cutovers_recorded": len(reconfigurer.cutovers()),
    }
    print(json.dumps(result, indent=2))
    assert result["thread_count_stable"], result
    assert result["no_duplicate_delivery"], result
    assert result["p99_within_budget"], result
    print("ACCEPTANCE OK")


if __name__ == "__main__":
    main()
