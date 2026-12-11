#!/usr/bin/env python3
"""Submit a T011 command to the isolated Linux lab mailbox.

This mirrors workspace/.lab/lab.py but decouples submission from waiting so a
long scenario can be polled across separate shell calls. The lab worker
provisions fresh old/new PostgreSQL containers per request for job 77824
(profile copies=2, service=postgres).

Usage:
  python3 tasks/t011/bin/lab_submit.py --seconds 220 --peers 2 -- \
      bash -lc 'cd /work && ruby tasks/t011/bin/peer.rb'
  python3 tasks/t011/bin/lab_submit.py --wait 240 -- \
      bash -lc 'cd /work && ruby tasks/t011/bin/peer.rb smoke --side old'
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import uuid
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parents[3]
INBOX = WORKSPACE / ".lab"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--peers", type=int, choices=range(1, 5), default=1)
    parser.add_argument("--seconds", type=int, choices=range(1, 241), default=200)
    parser.add_argument("--tools-only", action="store_true")
    parser.add_argument("--wait", type=int, default=0, help="wait up to N seconds for the result")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()

    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        command = ["bash", "-lc", "cd /work && ruby tasks/t011/bin/peer.rb orchestrate"]

    INBOX.mkdir(parents=True, exist_ok=True, mode=0o700)
    uid = uuid.uuid4().hex
    request_path = INBOX / f"{uid}.request"
    payload = {"command": command, "peers": args.peers, "seconds": args.seconds}
    if args.tools_only:
        payload["tools_only"] = True
    temporary = INBOX / f"{uid}.temporary"
    temporary.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    temporary.rename(request_path)

    tag = "fs" + uid[:16]
    result_path = INBOX / f"{uid}.result"
    print(json.dumps({
        "uid": uid,
        "tag": tag,
        "request": str(request_path),
        "result": str(result_path),
        "run_dir": str(WORKSPACE / "tasks" / "t011" / "runs" / tag),
        "command": command,
    }, ensure_ascii=False, indent=2))

    if not args.wait:
        return 0

    deadline = time.monotonic() + args.wait
    while time.monotonic() < deadline:
        if result_path.is_file():
            result = json.loads(result_path.read_text(encoding="utf-8"))
            for peer in result.get("peers", []):
                if args.peers > 1:
                    print(f"===== peer {peer['peer']} (code {peer['code']}) =====")
                print(peer.get("stdout", ""), end="")
                if peer.get("stderr"):
                    print(peer["stderr"], file=sys.stderr, end="")
            if result.get("error"):
                print(result["error"], file=sys.stderr)
            return int(result.get("code", 1))
        time.sleep(0.5)
    print("submit helper timed out waiting for result", file=sys.stderr)
    return 124


if __name__ == "__main__":
    raise SystemExit(main())
