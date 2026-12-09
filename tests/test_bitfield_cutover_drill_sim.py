"""Hermetic end-to-end test for the BITFIELD cutover drill orchestration.

Runs the real :class:`bitfield_cutover.scenario.Drill` timeline, Router,
writer workload and reconciliation against an in-memory Redis double that
executes the same atomic dedup / fence / BITFIELD steps as APPLY_LUA using
the pure-Python BITFIELD oracle.  No network or Redis server is required;
the live fixture path is covered by ``tests/test_bitfield_cutover.py`` and
the laboratory runs.
"""

from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from bitfield_cutover.schema import evaluate_ops  # noqa: E402
from bitfield_cutover.protocol import BatchRequest  # noqa: E402
import bitfield_cutover.scenario as scenario  # noqa: E402


class _ConnectionPool:
    def __init__(self, side: str):
        self.connection_kwargs = {"host": f"fake-{side}", "port": 6379}


class _FakeClient:
    def __init__(self, endpoint: "FakeEndpoint"):
        self.ep = endpoint
        self.connection_pool = _ConnectionPool(endpoint.side)

    def delete(self, key: str) -> int:
        self.ep.db.pop(key, None)
        return 1


class FakeEndpoint:
    """In-memory stand-in mirroring the APPLY_LUA script semantics."""

    def __init__(self, side: str, experiment: str, url: str | None = None):
        self.side = side
        self.experiment = experiment
        self.db: dict[str, bytes | str] = {}
        self.streams: dict[str, list[dict]] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.sets: dict[str, set[str]] = {}
        self.lock = threading.RLock()
        self.client = _FakeClient(self)
        self._seq = 0

    def k(self, *parts: str) -> str:
        return f"bfc:{self.experiment}:" + ":".join(parts)

    @property
    def log_key(self) -> str:
        return self.k("log")

    def idem_key(self, req_id: str) -> str:
        return self.k("idem", req_id)

    def fence_key(self) -> str:
        return self.k("fence", self.side)

    def ctl_key(self, name: str) -> str:
        return self.k("ctl", name)

    def ping(self) -> bool:
        return True

    def server_version(self) -> str:
        return "7.4.12-fake"

    def flushdb(self) -> None:
        with self.lock:
            self.db.clear()
            self.streams.clear()
            self.hashes.clear()
            self.sets.clear()

    def ctl_get(self, name: str) -> str | None:
        with self.lock:
            value = self.db.get(self.ctl_key(name))
            return value.decode() if isinstance(value, bytes) else value

    def ctl_set(self, name: str, value) -> None:
        if not isinstance(value, str):
            value = json.dumps(value, ensure_ascii=False, sort_keys=True)
        with self.lock:
            self.db[self.ctl_key(name)] = value

    def ctl_hset(self, name: str, field: str, value) -> None:
        if not isinstance(value, str):
            value = json.dumps(value, ensure_ascii=False, sort_keys=True)
        with self.lock:
            self.hashes.setdefault(self.ctl_key(name), {})[field] = value

    def ctl_hgetall(self, name: str) -> dict[str, str]:
        with self.lock:
            return dict(self.hashes.get(self.ctl_key(name), {}))

    def register_peer(self, peer: int) -> int:
        key = self.ctl_key("members")
        with self.lock:
            self.sets.setdefault(key, set()).add(str(peer))
        return 1

    def member_count(self) -> int:
        with self.lock:
            return len(self.sets.get(self.ctl_key("members"), set()))

    def set_fence(self, generation: str) -> None:
        with self.lock:
            self.db[self.fence_key()] = generation

    def clear_fence(self) -> None:
        with self.lock:
            self.db.pop(self.fence_key(), None)

    def get_fence(self) -> str | None:
        value = self.db.get(self.fence_key())
        return value.decode() if isinstance(value, bytes) else value

    def _apply_argv(self, argv: list[str], via_override: str | None = None) -> str:
        idem_k, log_k, fence_k, req_id, device_key, _tokens, envelope_json, via = argv
        with self.lock:
            prior = self.db.get(idem_k)
            if prior is not None:
                receipt = json.loads(prior)
                return json.dumps(
                    {"status": "duplicate", "req_id": req_id, "receipt": receipt}
                )
            if fence_k:
                fence = self.db.get(fence_k)
                if isinstance(fence, bytes):
                    fence = fence.decode()
                if fence:
                    return json.dumps(
                        {"status": "fenced", "req_id": req_id, "generation": fence}
                    )
            envelope = BatchRequest.from_json(envelope_json)
            initial = self.db.get(device_key) or b""
            if isinstance(initial, str):
                initial = initial.encode()
            replies, new_bytes = evaluate_ops(envelope.ops, initial)
            receipt = {"req_id": req_id, "reply": replies, "tokens": envelope.tokens()}
            receipt_json = json.dumps(receipt, ensure_ascii=False)
            self.db[idem_k] = receipt_json
            self.db[device_key] = new_bytes
            self._seq += 1
            stream_id = f"{int(time.time() * 1000)}-{self._seq}"
            self.streams.setdefault(log_k, []).append(
                {
                    "stream_id": stream_id,
                    "req_id": req_id,
                    "envelope": envelope_json,
                    "receipt": receipt_json,
                    "via": via_override or via,
                }
            )
            return json.dumps(
                {"status": "applied", "req_id": req_id, "receipt": receipt},
                ensure_ascii=False,
            )

    def apply_envelope(
        self, envelope: BatchRequest, via: str = "native", use_fence: bool = True
    ) -> dict:
        argv = [
            self.idem_key(envelope.req_id),
            self.log_key,
            self.fence_key() if use_fence else "",
            envelope.req_id,
            envelope.device_key("bfc", self.experiment),
            json.dumps(envelope.tokens()),
            envelope.to_json(),
            via,
        ]
        return json.loads(self._apply_argv(argv))

    def pipeline_apply(self, envelopes, via: str = "replay", use_fence: bool = False):
        return [
            self.apply_envelope(env, via=via, use_fence=use_fence) for env in envelopes
        ]

    def stored_receipt(self, req_id: str) -> dict | None:
        value = self.db.get(self.idem_key(req_id))
        return json.loads(value) if value else None

    def log_entries(self) -> list[dict]:
        rows = []
        for entry in self.streams.get(self.log_key, []):
            rows.append(
                {
                    "stream_id": entry["stream_id"],
                    "req_id": entry["req_id"],
                    "envelope": BatchRequest.from_json(entry["envelope"]),
                    "receipt": json.loads(entry["receipt"]),
                    "via": entry["via"],
                }
            )
        return rows

    def raw_get(self, key: str) -> bytes:
        value = self.db.get(key)
        if value is None:
            return b""
        return value if isinstance(value, bytes) else value.encode()

    def bitfield_read(self, key: str, specs) -> list[int | None]:
        from bitfield_cutover.schema import BitPacker

        packer = BitPacker(self.raw_get(key))
        return [packer.read_field(fmt, offset) for fmt, offset in specs]


@pytest.fixture
def fake_endpoints(monkeypatch):
    monkeypatch.setattr(scenario, "Endpoint", FakeEndpoint)
    tiny = dict(scenario.DURATIONS["quick"])
    tiny.update(
        {
            "baseline": 0.3,
            "boundary": 0.2,
            "storm": 0.2,
            "cutover_1": 0.8,
            "steady": 0.3,
            "cutover_2": 0.8,
            "tail": 0.3,
            "switch_offset": 0.3,
            "writers": 1,
        }
    )
    monkeypatch.setitem(scenario.DURATIONS, "quick", tiny)


def test_full_drill_passes_all_acceptance_gates(tmp_path, monkeypatch, fake_endpoints):
    experiment = f"pytestsim{int(time.time()) % 100000}"
    monkeypatch.setenv("LAB_EXPERIMENT", experiment)
    monkeypatch.setenv("LAB_PEER", "0")
    monkeypatch.setenv("LAB_PEERS", "1")

    args = scenario.build_parser().parse_args(
        [
            "--quick",
            "--writers",
            "1",
            "--rate-per-peer",
            "0",
            "--fault-rate",
            "0.0",
            "--evidence-root",
            str(tmp_path),
        ]
    )
    code = scenario.Drill(args).run()
    assert code == 0

    report_path = tmp_path / experiment / "report.json"
    assert report_path.is_file()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["overall_pass"] is True
    assert all(check["pass"] for check in report["checks"]), [
        c for c in report["checks"] if not c["pass"]
    ]
    assert report["throughput"]["ratio"] >= scenario.THROUGHPUT_GATE
    assert report["reconciliation"]["state_pass"] is True
    assert report["reconciliation"]["receipt_pass"] is True
    assert report["reconciliation"]["replica_pass"] is True
    assert report["storm"]["pass"] is True
    assert report["resend"]["pass"] is True
    assert report["checks"][8]["pass"] is True  # zero business failures
