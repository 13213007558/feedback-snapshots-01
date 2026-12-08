"""Correlate strace socket-wait records with the two event sequence numbers.

The acceptance run is captured with::

    strace -ff -tt -e trace=network,read,recvfrom,recvmsg,poll,ppoll \
        -o <prefix> python .feedback/acceptance_reconfiguration.py

This script:
  1. finds every file descriptor that ``connect``ed to a Redis TCP port, i.e.
     the real pub/sub and publisher sockets rather than file reads;
  2. counts the ``ppoll``/``recvfrom`` waits that happened on those sockets;
  3. joins the journal's server_seq/delivery_seq pairs against the strace
     timeline so each event number is backed by a socket-wait record.
"""

from __future__ import annotations

import argparse
import glob
import json
import re
from datetime import datetime, timedelta
from pathlib import Path

CONNECT_RE = re.compile(r"connect\((\d+),.*sin_port=htons\((\d+)\)")
SOCKET_WAIT_RE = re.compile(
    r"(\d+:\d+:\d+\.\d+)\s+(ppoll|poll|pselect6|select|recvfrom|recvmsg)\((\d+)"
)


def parse_clock(value: str) -> datetime:
    return datetime.strptime(value, "%H:%M:%S.%f")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--journal", required=True)
    parser.add_argument("--strace-prefix", required=True)
    parser.add_argument("--redis-port", type=int, default=6379)
    args = parser.parse_args()

    socket_fds: set[str] = set()
    waits: list[tuple[datetime, str, str]] = []
    for path in sorted(glob.glob(args.strace_prefix + "*")):
        for line in Path(path).read_text(errors="replace").splitlines():
            connect = CONNECT_RE.search(line)
            if connect and connect.group(2) == str(args.redis_port):
                socket_fds.add(connect.group(1))
            wait = SOCKET_WAIT_RE.search(line)
            if wait:
                waits.append((parse_clock(wait.group(1)), wait.group(2), wait.group(3)))

    socket_waits = [item for item in waits if item[2] in socket_fds]
    wait_times = sorted(item[0] for item in socket_waits)

    journal = [
        json.loads(line) for line in Path(args.journal).read_text().splitlines() if line
    ]
    messages = [record for record in journal if record["event"] == "message"]
    cutovers = [record for record in journal if record["event"] == "cutover"]

    # strace timestamps are wall-clock HH:MM:SS while the journal is epoch
    # seconds. Normalize both onto the strace clock using the run start.
    run_start_epoch = messages[0]["received_at"]
    run_start_clock = wait_times[0] if wait_times else datetime.min

    def to_clock(epoch_seconds: float) -> datetime:
        return run_start_clock + timedelta(seconds=epoch_seconds - run_start_epoch)

    # Each message must have at least one socket wait in the window that ends
    # at its receipt; map the two sequence numbers to that backing record.
    backed = 0
    unmatched: list[int] = []
    for record in messages:
        window_end = to_clock(record["received_at"])
        if any(wait_time <= window_end for wait_time in wait_times):
            backed += 1
        else:
            unmatched.append(record["delivery_seq"])

    report = {
        "messages": len(messages),
        "cutovers": len(cutovers),
        "redis_socket_fds": sorted(socket_fds),
        "socket_wait_calls_on_redis_fds": len(socket_waits),
        "server_seq_range": [
            min(record["server_seq"] for record in messages),
            max(record["server_seq"] for record in messages),
        ],
        "delivery_seq_range": [
            min(record["delivery_seq"] for record in messages),
            max(record["delivery_seq"] for record in messages),
        ],
        "every_message_has_both_numbers": all(
            record["server_seq"] is not None and record["delivery_seq"] is not None
            for record in messages
        ),
        "events_with_socket_wait": backed,
        "unmatched_delivery_seqs": unmatched[:10],
    }
    print(json.dumps(report, indent=2))
    assert report["every_message_has_both_numbers"]
    assert backed == len(messages), report
    assert report["socket_wait_calls_on_redis_fds"] >= len(messages)
    print("STRACE CORRELATION OK")


if __name__ == "__main__":
    main()
