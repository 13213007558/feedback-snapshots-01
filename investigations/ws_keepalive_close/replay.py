"""Replay two simulated WebSocket connections from control frames only.

The driver uses websockets' real asyncio Connection, ServerProtocol, and
keepalive task. It never records application data: the only inputs are Ping,
Pong, Close, and TCP EOF; the fake transport records frame opcodes and sizes.

Run from the repository root:

    python -m investigations.ws_keepalive_close.replay

Outputs JSON and Markdown reports under investigations/ws_keepalive_close/out/.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
from pathlib import Path
from typing import Any

from websockets.asyncio.connection import Connection
from websockets.frames import CLOSE, DATA_OPCODES, PONG, TEXT, Close, Frame
from websockets.protocol import OPEN
from websockets.server import ServerProtocol


HERE = Path(__file__).resolve().parent
TIMELINES = HERE / "timelines"
OUT = HERE / "out"

# Compress a 60-second incident into 0.6 seconds of replay time.
SCALE = 0.01


class Ledger:
    """Ordered record of control-plane events. No payloads are stored."""

    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop
        self.t0 = loop.time()
        self.entries: list[dict[str, Any]] = []

    def now(self) -> float:
        return self.loop.time() - self.t0

    def record(self, event: str, **fields: Any) -> dict[str, Any]:
        entry = {"t": round(self.now() / SCALE, 3), "event": event, **fields}
        self.entries.append(entry)
        return entry

    def find(self, event: str) -> list[dict[str, Any]]:
        return [entry for entry in self.entries if entry["event"] == event]

    def last(self, event: str) -> dict[str, Any] | None:
        matches = self.find(event)
        return matches[-1] if matches else None


class LogCapture(logging.Handler):
    def __init__(self, ledger: Ledger) -> None:
        super().__init__(logging.DEBUG)
        self.ledger = ledger
        self.messages: list[tuple[str, str]] = []

    def emit(self, record: logging.LogRecord) -> None:
        # Drop frame logs for data frames so no application payload is stored.
        if record.msg in ("< %s", "> %s") and isinstance(record.args, tuple):
            frame = record.args[0]
            if isinstance(frame, Frame) and frame.opcode in DATA_OPCODES:
                return
        message = record.getMessage()
        self.messages.append((record.levelname, message))
        if message == "- timed out waiting for keepalive pong":
            self.ledger.record("keepalive_timeout", level=record.levelname)
        elif message == "keepalive ping failed":
            self.ledger.record("alert", level=record.levelname, text=message)
        elif message.startswith("= connection is "):
            self.ledger.record("state", state=message.removeprefix("= connection is "))
        elif message == "connection closed":
            self.ledger.record("connection_closed_log")


class RecordingProtocol(ServerProtocol):
    def __init__(self, ledger: Ledger, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.ledger = ledger

    def send_ping(self, data: bytes) -> None:
        super().send_ping(data)
        self.ledger.record("ping_sent", id=bytes(data).decode("ascii", "replace"))

    def send_pong(self, data: bytes) -> None:
        super().send_pong(data)
        self.ledger.record("pong_sent", id=bytes(data).decode("ascii", "replace"))

    def send_close(self, code=None, reason: str = "") -> None:
        super().send_close(code, reason)
        close = self.close_sent
        self.ledger.record(
            "close_frame_sent",
            code=None if close is None else int(close.code),
            reason="" if close is None else close.reason,
            triggered_by="close()",
        )

    def fail(self, code, reason: str = "") -> None:
        self.ledger.record("fail_called", code=int(code), reason=reason)
        super().fail(code, reason)
        close = self.close_sent
        if close is not None:
            self.ledger.record(
                "close_frame_sent",
                code=int(close.code),
                reason=close.reason,
                triggered_by="fail()",
            )

    def recv_frame(self, frame: Frame) -> None:
        super().recv_frame(frame)
        if frame.opcode is PONG:
            self.ledger.record(
                "pong_received",
                id=bytes(frame.data).decode("ascii", "replace"),
            )
        elif frame.opcode is CLOSE:
            close = self.close_rcvd
            self.ledger.record(
                "close_frame_processed",
                code=None if close is None else int(close.code),
                reason="" if close is None else close.reason,
                order=(
                    None
                    if self.close_rcvd_then_sent is None
                    else "remote_then_local"
                    if self.close_rcvd_then_sent
                    else "local_then_remote"
                ),
            )
            if self.close_rcvd_then_sent:
                self.ledger.record(
                    "close_frame_sent",
                    code=int(close.code),
                    reason=close.reason,
                    triggered_by="echo",
                )


class RecordingConnection(Connection):
    def __init__(
        self, protocol: RecordingProtocol, ledger: Ledger, **kwargs: Any
    ) -> None:
        super().__init__(protocol, **kwargs)
        self.ledger = ledger
        self.hb_seq = 0
        self.close_send_calls = 0

    async def ping(self, data=None):
        if data is None:
            self.hb_seq += 1
            data = f"hb-{self.hb_seq:02d}".encode()
        return await super().ping(data)

    def send_data(self) -> None:
        self.close_send_calls += 1
        super().send_data()

    def data_received(self, data: bytes) -> None:
        # Only length and opcode are of interest; never log the payload.
        self.ledger.record("tcp_bytes_received", nbytes=len(data))
        fail = self.ledger.last("fail_called")
        opcode = data[0] & 0x0F if data else None
        super().data_received(data)
        if fail is not None and opcode == CLOSE and self.protocol.close_rcvd is None:
            self.ledger.record(
                "inbound_close_ignored_after_fail",
                note="fail() replaced the parser with discard() (RFC 6455 7.1.7)",
            )

    def eof_received(self) -> None:
        self.ledger.record("tcp_eof_received")
        super().eof_received()

    def connection_lost(self, exc: Exception | None) -> None:
        self.ledger.record(
            "connection_lost", exc=None if exc is None else type(exc).__name__
        )
        super().connection_lost(exc)


class FakeTransport:
    def __init__(self, loop: asyncio.AbstractEventLoop, ledger: Ledger) -> None:
        self.loop = loop
        self.ledger = ledger
        self.conn: RecordingConnection | None = None
        self.eof_written = False
        self.closing = False
        self.lost = False
        self.aborted = False

    def write(self, data: bytes) -> None:
        # Record only the opcode and length, never message content.
        opcode = data[0] & 0x0F if data else None
        self.ledger.record("tcp_bytes_sent", opcode=opcode, nbytes=len(data))

    def write_eof(self) -> None:
        self.eof_written = True
        self.ledger.record("tcp_eof_sent")

    def close(self) -> None:
        self.closing = True
        self.ledger.record("tcp_close_requested")
        self.loop.call_soon(self.fire_lost)

    def abort(self) -> None:
        self.aborted = True
        self.closing = True
        self.ledger.record("transport_abort")
        self.loop.call_soon(self.fire_lost)

    def fire_lost(self) -> None:
        if not self.lost:
            self.lost = True
            assert self.conn is not None
            self.conn.connection_lost(None)

    def can_write_eof(self) -> bool:
        return True

    def is_closing(self) -> bool:
        return self.closing

    def set_write_buffer_limits(self, high=None, low=None) -> None:
        pass

    def pause_reading(self) -> None:
        pass

    def resume_reading(self) -> None:
        pass

    def get_extra_info(self, name: str, default=None):
        return default


async def wait_for(ledger: Ledger, predicate, timeout: float = 3.0) -> dict[str, Any]:
    deadline = ledger.loop.time() + timeout
    while ledger.loop.time() < deadline:
        for entry in ledger.entries:
            if predicate(entry):
                return entry
        await asyncio.sleep(0.001)
    raise TimeoutError("condition not observed")


def close_frame(code: int, reason: str) -> bytes:
    return Frame(CLOSE, Close(code, reason).serialize()).serialize(mask=True)


def pong_frame(payload: bytes) -> bytes:
    return Frame(PONG, payload).serialize(mask=True)


async def run(scenario: dict[str, Any]) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    ledger = Ledger(loop)

    handler = LogCapture(ledger)
    logger = logging.getLogger("websockets.server")
    logger.handlers[:] = [handler]
    logger.setLevel(logging.DEBUG)
    logger.propagate = False

    config = scenario["config"]
    protocol = RecordingProtocol(ledger, state=OPEN)
    conn = RecordingConnection(
        protocol,
        ledger,
        ping_interval=config["ping_interval"] * SCALE,
        ping_timeout=config["ping_timeout"] * SCALE,
        close_timeout=config["close_timeout"] * SCALE,
    )
    transport = FakeTransport(loop, ledger)
    transport.conn = conn
    conn.connection_made(transport)
    conn.start_keepalive()

    delivered_close = False

    async def sleep_until(t: float) -> None:
        delay = t * SCALE - ledger.now()
        if delay > 0:
            await asyncio.sleep(delay)

    for event in scenario["events"]:
        name = event["event"]
        t = event["t"]

        if name == "open":
            ledger.record("replay_open", note=event.get("note", ""))

        elif name == "ping_sent":
            await wait_for(
                ledger,
                lambda e, i=event["id"]: e["event"] == "ping_sent" and e.get("id") == i,
            )

        elif name == "pong_received":
            await wait_for(
                ledger,
                lambda e, i=event["id"]: e["event"] == "ping_sent" and e.get("id") == i,
            )
            await sleep_until(t)
            conn.data_received(pong_frame(event["id"].encode()))

        elif name == "browser_close_sent":
            await sleep_until(t)
            ledger.record(
                "browser_claims_close_sent",
                code=event["code"],
                reason=event["reason"],
                source="browser",
            )

        elif name == "keepalive_timeout":
            await wait_for(ledger, lambda e: e["event"] == "keepalive_timeout")

        elif name == "close_received":
            await sleep_until(t)
            conn.data_received(close_frame(event["code"], event["reason"]))
            delivered_close = True

        elif name == "close_arrived_after_fail":
            await wait_for(ledger, lambda e: e["event"] == "fail_called")
            await sleep_until(t)
            conn.data_received(close_frame(event["code"], event["reason"]))
            delivered_close = True

        elif name == "eof_received":
            await sleep_until(t)
            conn.eof_received()

        elif name == "transport_abort":
            await wait_for(ledger, lambda e: e["event"] == "transport_abort")

        elif name == "data_frame":
            await sleep_until(t)
            payload = event["payload"].encode()
            ledger.record("data_frame_injected", nbytes=len(payload))
            conn.data_received(Frame(TEXT, payload).serialize(mask=True))

        elif name == "connection_lost":
            await sleep_until(t)
            if not transport.lost:
                transport.lost = True
                conn.connection_lost(None)

        else:
            raise AssertionError(f"unsupported event: {name}")

    # Let the real keepalive task finish its error path so the alert is
    # produced by the library, not synthesized by this harness.
    if conn.keepalive_task is not None:
        try:
            await asyncio.wait_for(conn.keepalive_task, timeout=1.0)
        except (asyncio.CancelledError, TimeoutError, Exception):
            pass
        conn.keepalive_task = None

    # Last Pong matched to a Ping that was actually sent.
    pings = {entry["id"]: entry for entry in ledger.find("ping_sent")}
    pongs = [
        entry for entry in ledger.find("pong_received") if entry.get("id") in pings
    ]
    last_pong = pongs[-1] if pongs else None
    last_ping = ledger.find("ping_sent")[-1] if ledger.find("ping_sent") else None

    processed_close = ledger.last("close_frame_processed")
    sent_close = ledger.last("close_frame_sent")
    if protocol.close_sent is not None:
        sent_close = {
            "code": int(protocol.close_sent.code),
            "reason": protocol.close_sent.reason,
            "triggered_by": "echo" if protocol.close_rcvd_then_sent else "local",
        }
    order = None
    if protocol.close_rcvd is not None and protocol.close_sent is not None:
        order = (
            "remote_then_local"
            if protocol.close_rcvd_then_sent
            else "local_then_remote"
        )

    remote_eof = bool(ledger.find("tcp_eof_received"))
    local_abort = bool(ledger.find("transport_abort"))
    fail = ledger.last("fail_called")

    if processed_close is not None:
        remote_close = "observed"
        remote_close_reason = "close_frame_processed_before_teardown"
        proven_absent = False
    elif (
        delivered_close
        and fail is not None
        and ledger.find("tcp_bytes_received")[-1]["t"] > fail["t"]
    ):
        remote_close = "undetermined"
        remote_close_reason = "inbound_close_arrived_after_local_fail_discarded"
        proven_absent = False
    elif remote_eof and processed_close is None:
        remote_close = "not_observed"
        remote_close_reason = "tcp_eof_without_close_frame"
        proven_absent = False
    else:
        remote_close = "undetermined"
        remote_close_reason = "no_close_evidence_in_replay"
        proven_absent = False

    summary = {
        "id": scenario["id"],
        "title": scenario["title"],
        "alert": scenario["alert"],
        "last_confirmed_heartbeat": None
        if last_pong is None
        else {"id": last_pong["id"], "at": last_pong["t"], "kind": "pong_received"},
        "last_ping_sent": None
        if last_ping is None
        else {"id": last_ping["id"], "at": last_ping["t"]},
        "close_direction": {
            "remote_close_seen_by_protocol": processed_close is not None,
            "remote_close": None
            if processed_close is None
            else {"code": processed_close["code"], "reason": processed_close["reason"]},
            "local_close_sent": sent_close
            if sent_close is None
            else {
                "code": sent_close["code"],
                "reason": sent_close["reason"],
                "triggered_by": sent_close["triggered_by"],
            },
            "order": order,
        },
        "remote_close": remote_close,
        "remote_close_reason": remote_close_reason,
        "remote_close_proven_absent": proven_absent,
        "tcp": {
            "remote_eof_observed": remote_eof,
            "local_eof_sent": transport.eof_written,
            "local_abort": local_abort,
            "send_context_drains_after_close": conn.close_send_calls,
        },
        "final_state": protocol.state.name,
        "close_code_reported": conn.close_code,
        "close_exception": str(conn.close_exc),
        "ledger": ledger.entries,
        "log_messages": handler.messages,
    }
    return summary


def md_table(entries: list[dict[str, Any]]) -> str:
    skip = {
        "tcp_bytes_received",
        "tcp_bytes_sent",
        "tcp_close_requested",
        "state",
        "replay_open",
        "connection_closed_log",
    }
    lines = [
        "| t (s) | event | evidence |",
        "|---:|---|---|",
    ]
    for entry in entries:
        if entry["event"] in skip:
            continue
        evidence = {
            key: value for key, value in entry.items() if key not in {"t", "event"}
        }
        lines.append(f"| {entry['t']:.3f} | `{entry['event']}` | {evidence} |")
    return "\n".join(lines)


def render(summary: dict[str, Any]) -> str:
    hb = summary["last_confirmed_heartbeat"]
    ping = summary["last_ping_sent"]
    direction = summary["close_direction"]
    return "\n".join(
        [
            f"# {summary['id']}: {summary['title']}",
            "",
            f"- Last confirmed heartbeat: `{hb}`",
            f"- Last Ping sent: `{ping}`",
            f"- Close direction: `{direction}`",
            f"- Remote close field: `{summary['remote_close']}` "
            f"(`{summary['remote_close_reason']}`)",
            f"- Remote close proven absent: `{summary['remote_close_proven_absent']}`",
            f"- TCP: `{summary['tcp']}`",
            f"- Final state: `{summary['final_state']}`",
            f"- Close code reported: `{summary['close_code_reported']}`",
            f"- Close exception: `{summary['close_exception']}`",
            "",
            md_table(summary["ledger"]),
            "",
        ]
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scenario", default=None)
    args = parser.parse_args()

    OUT.mkdir(exist_ok=True)
    paths = sorted(TIMELINES.glob("*.json"))
    if args.scenario:
        paths = [TIMELINES / f"{args.scenario}.json"]

    results = []
    for path in paths:
        scenario = json.loads(path.read_text())
        summary = asyncio.run(run(scenario))
        results.append(summary)

        (OUT / f"{scenario['id']}.json").write_text(
            json.dumps(summary, indent=2) + "\n"
        )
        (OUT / f"{scenario['id']}.md").write_text(render(summary))

        expect = scenario["expect"]
        actual = {
            "last_confirmed_heartbeat_id": None
            if summary["last_confirmed_heartbeat"] is None
            else summary["last_confirmed_heartbeat"]["id"],
            "last_ping_sent_id": None
            if summary["last_ping_sent"] is None
            else summary["last_ping_sent"]["id"],
            "close_received": summary["close_direction"]["remote_close"],
            "close_order": summary["close_direction"]["order"],
            "remote_close_state": summary["remote_close"],
            "remote_close_observed": summary["remote_close"] == "observed",
            "remote_close_proven_absent": summary["remote_close_proven_absent"],
            "close_code_reported": int(summary["close_code_reported"]),
            "remote_eof_observed": summary["tcp"]["remote_eof_observed"],
            "local_abort": summary["tcp"]["local_abort"],
            "close_exception": summary["close_exception"],
        }
        for key, expected in expect.items():
            if actual.get(key) != expected:
                raise AssertionError(
                    f"{scenario['id']}: {key}: "
                    f"expected {expected!r}, got {actual.get(key)!r}"
                )
        print(f"replayed {scenario['id']}: ok")

    (OUT / "summary.json").write_text(json.dumps(results, indent=2) + "\n")
    print(f"wrote {len(results)} report(s) to {OUT}")


if __name__ == "__main__":
    main()
