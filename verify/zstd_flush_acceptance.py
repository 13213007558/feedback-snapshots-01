#!/usr/bin/env python3
"""Reproducible two-process acceptance for zstd flush-vs-frame-end semantics.

Question SS-261208-B19 (``中途 flush 与真正结束的线格式差异``).

The acceptance models the reported production shape: a collection process
compresses a stream with intermediate ``ZSTD_e_flush`` boundaries and hands the
wire bytes to another process over a real OS pipe.  Clients must be able to
read the flushed prefixes incrementally, but a complete object may only be
signed off when the decoder reaches clean frame end (``ZstdDecompressionObj.eof``
becomes true; the content checksum is verified while the final bytes are
consumed).  A flush boundary is a block boundary, not an object boundary.

The harness has two layers:

* Lock-step two-process scenarios (producer role + consumer role connected by
  a pipe, JSON control channels over extra pipes) pin the exact plaintext
  prefix readable after every flush and the exact sign-off moment for the
  required cases: multiple mid-stream flushes, normal close, loss of the last
  segment (SIGKILL after flushes plus byte-exact tail truncation), and writes
  after flush.  Empty-input variants separate a valid empty frame from a
  zero-byte transport.
* An adversarial batch role replays truncated / corrupted / garbage wires at
  several read granularities for both shipped backends (``cext`` and
  ``cffi``), and the driver compares real wire byte counts, wire hashes and
  decompression state across the two backends.

Performance gates are measured with fresh subprocesses and peak-RSS deltas:

* 16 MiB deterministic healthy input streamed in bounded chunks: extra peak
  RSS of the consumer under 12 MiB for each backend.
* The phrase corpus, one local two-process pass, finishes under 10 seconds.

Only the Python standard library and ``zstandard`` are required.  Exit code is
non-zero if any assertion or gate fails.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import resource
import select
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
VERIFY_DIR = Path(__file__).resolve().parent
SCRIPT = VERIFY_DIR / "zstd_flush_acceptance.py"
CORPUS_PATH = VERIFY_DIR / "corpus" / "phrases.txt"

QUESTION_ID = "SS-261208-B19"
BACKENDS = ("cext", "cffi")

MEM_INPUT_BYTES = 16 * 1024 * 1024
RSS_EXTRA_LIMIT_BYTES = 12 * 1024 * 1024
PHRASE_PASS_LIMIT_SECONDS = 10.0
PHRASE_REPEAT = 256
STREAM_CHUNK = 64 * 1024
LOCKSTEP_READ_CHUNK = 4096
ROLE_TIMEOUT_SECONDS = 60.0

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"

VERDICT_SIGNED = "complete_signed_off"
VERDICT_INCOMPLETE = "incomplete_open"
VERDICT_ERROR = "rejected_error"


class AcceptanceError(RuntimeError):
    """The harness itself could not execute the acceptance protocol."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rss_to_bytes(ru_maxrss: int) -> int:
    """Normalise getrusage.ru_maxrss to bytes (macOS reports bytes, Linux KB)."""
    if sys.platform == "darwin":
        return int(ru_maxrss)
    return int(ru_maxrss) * 1024


def current_peak_rss_bytes() -> int:
    return rss_to_bytes(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)


def load_phrases() -> list[str]:
    phrases: list[str] = []
    try:
        text = CORPUS_PATH.read_text(encoding="utf-8")
    except OSError:
        text = ""
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            phrases.append(line)
    if not phrases:
        phrases = [
            "采集进程中途刷新 zstd 块边界",
            "flush 不是帧结束",
            "只有 frame end 才能签收",
            "错误流必须被拒绝",
        ]
    return phrases


PHRASES = load_phrases()


def make_segment(seg: dict[str, Any]) -> bytes:
    """Build one deterministic plaintext segment from a phrase definition."""
    phrase = PHRASES[int(seg["phrase"]) % len(PHRASES)]
    repeat = int(seg.get("repeat", 1))
    base = f"{phrase} [seg{int(seg.get('phrase', 0)):02d}] ".encode("utf-8")
    return base * repeat


def segment_length(seg: dict[str, Any]) -> int:
    return len(make_segment(seg))


def role_env(backend: str) -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHON_ZSTANDARD_IMPORT_POLICY"] = backend
    env["PYTHONUNBUFFERED"] = "1"
    return env


def read_json_line(stream: Any, timeout: float = ROLE_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Read one JSON line from a text stream, timing out instead of hanging."""
    fd = stream.fileno()
    ready, _, _ = select.select([fd], [], [], timeout)
    if not ready:
        raise AcceptanceError(f"timed out after {timeout:.0f}s waiting for role reply")
    line = stream.readline()
    if line == "":
        raise AcceptanceError("role closed its reply channel unexpectedly")
    line = line.strip()
    if not line:
        return {}
    return json.loads(line)


def read_prefixed_text_line(stream: Any, prefix: str, timeout: float = ROLE_TIMEOUT_SECONDS) -> dict[str, Any]:
    fd = stream.fileno()
    while True:
        ready, _, _ = select.select([fd], [], [], timeout)
        if not ready:
            raise AcceptanceError(f"timed out after {timeout:.0f}s waiting for {prefix}")
        line = stream.readline()
        if line == "":
            raise AcceptanceError(f"role stdout closed before {prefix}")
        line = line.strip()
        if line.startswith(prefix):
            return json.loads(line[len(prefix):].strip())


# ---------------------------------------------------------------------------
# Scenario definitions (single source of truth for driver and producer role)
# ---------------------------------------------------------------------------


def w(phrase: int, repeat: int) -> dict[str, Any]:
    return {"op": "write", "seg": {"phrase": phrase, "repeat": repeat}}


FLUSH_BLOCK = {"op": "flush_block"}
FRAME_END = {"op": "frame_end"}

SCENARIOS: dict[str, dict[str, Any]] = {
    "multi_flush": {
        "title": "多次中途刷新后正常关闭",
        "ending": "complete",
        "steps": [
            w(0, 10), FLUSH_BLOCK,
            w(1, 12), FLUSH_BLOCK,
            w(2, 10), FLUSH_BLOCK,
            w(3, 14), FLUSH_BLOCK,
            w(4, 8), FLUSH_BLOCK,
            FRAME_END,
        ],
    },
    "normal_close": {
        "title": "无中途块刷新、一次正常关闭",
        "ending": "complete",
        "steps": [w(5, 18), w(6, 16), w(7, 12), FRAME_END],
    },
    "write_after_flush": {
        "title": "刷新后继续写入同一帧再关闭",
        "ending": "complete",
        "steps": [
            w(8, 12), FLUSH_BLOCK,
            w(9, 10), w(10, 12), FLUSH_BLOCK,
            w(11, 10), FLUSH_BLOCK,
            w(12, 14), FRAME_END,
        ],
    },
    "empty_close": {
        "title": "空输入的完整空帧正常关闭",
        "ending": "complete",
        "steps": [FRAME_END],
    },
    "lost_tail": {
        "title": "多次刷新后进程消失、最后一段丢失",
        "ending": "abort",
        "steps": [
            w(13, 12), FLUSH_BLOCK,
            w(14, 12), FLUSH_BLOCK,
            w(15, 12), FLUSH_BLOCK,
            w(16, 12), FLUSH_BLOCK,
        ],
    },
    "empty_flush_abort": {
        "title": "空输入仅块刷新后进程消失（零字节传输）",
        "ending": "abort",
        "steps": [FLUSH_BLOCK],
    },
}

REQUIRED_SCENARIO_GROUPS = {
    "multiple_mid_flushes": "multi_flush",
    "normal_close": "normal_close",
    "write_after_flush": "write_after_flush",
    "lost_last_segment": "lost_tail",
    "empty_distinction": "empty_close",
}


def expected_plaintext(scenario: dict[str, Any]) -> tuple[bytes, list[int]]:
    """Return full expected plaintext and cumulative length after each step."""
    parts: list[bytes] = []
    cumulative: list[int] = []
    total = 0
    for step in scenario["steps"]:
        if step["op"] == "write":
            data = make_segment(step["seg"])
            parts.append(data)
            total += len(data)
        cumulative.append(total)
    return b"".join(parts), cumulative


# ---------------------------------------------------------------------------
# Minimal zstd wire parser: frame header + block boundaries (best effort)
# ---------------------------------------------------------------------------


def parse_zstd_wire(data: bytes) -> dict[str, Any]:
    """Parse just enough of a zstd frame to locate block boundaries.

    Returns magic/header facts and absolute offsets of block payload ends.
    This is an observation aid; the decoder remains the source of truth.
    """
    info: dict[str, Any] = {
        "magic_ok": data[:4] == ZSTD_MAGIC,
        "header_length": None,
        "content_checksum": False,
        "single_segment": False,
        "block_count": 0,
        "block_ends": [],
        "last_block_offset": None,
        "frame_end_offset": None,
        "parse_error": None,
    }
    if not info["magic_ok"] or len(data) < 6:
        info["parse_error"] = "bad magic or too short"
        return info
    pos = 4
    descriptor = data[pos]
    pos += 1
    fcs_flag = (descriptor >> 6) & 0x03
    single_segment = bool(descriptor & 0x20)
    info["single_segment"] = single_segment
    info["content_checksum"] = bool(descriptor & 0x04)
    did_flag = descriptor & 0x03

    if single_segment:
        fcs_sizes = {0: 1, 1: 2, 2: 4, 3: 8}
        pos += fcs_sizes[fcs_flag]
    else:
        pos += 1  # window descriptor
    did_sizes = {0: 0, 1: 2, 2: 4, 3: 4}
    pos += did_sizes[did_flag]
    info["header_length"] = pos

    try:
        while pos + 3 <= len(data):
            header = data[pos] | (data[pos + 1] << 8) | (data[pos + 2] << 16)
            last_block = bool(header & 0x01)
            block_type = (header >> 1) & 0x03
            block_size = header >> 3
            block_header_offset = pos
            pos += 3
            payload_start = pos
            pos += block_size
            if pos > len(data):
                info["parse_error"] = "block payload overruns wire"
                break
            info["block_count"] += 1
            info["block_ends"].append(pos)
            if last_block:
                info["last_block_offset"] = block_header_offset
                if info["content_checksum"]:
                    pos += 4
                info["frame_end_offset"] = pos
                break
            if block_type == 3:
                info["parse_error"] = "reserved block type"
                break
    except IndexError as exc:  # pragma: no cover - defensive
        info["parse_error"] = f"index error: {exc}"
    return info


# ---------------------------------------------------------------------------
# Shared incremental client contract
# ---------------------------------------------------------------------------


class IncrementalClient:
    """Honest client: sign off only when the streaming decoder reaches eof."""

    def __init__(self, zmodule: Any, chunk_size: int = LOCKSTEP_READ_CHUNK):
        self.z = zmodule
        self.chunk_size = chunk_size
        self.dobj = zmodule.ZstdDecompressor().decompressobj()
        self.fed_bytes = 0
        self.output_bytes = 0
        self.sha = hashlib.sha256()
        self.error_type: str | None = None
        self.error_message: str | None = None
        self.last_output = b""
        self.observations: list[dict[str, Any]] = []

    def feed(self, data: bytes, seq: int | None = None) -> dict[str, Any]:
        self.fed_bytes += len(data)
        if self.error_type is not None:
            obs = self._observation(seq)
            self.observations.append(obs)
            return obs
        try:
            produced = self.dobj.decompress(data)
        except self.z.ZstdError as exc:  # type: ignore[attr-defined]
            self.error_type = type(exc).__name__
            self.error_message = str(exc)
            self.last_output = b""
            obs = self._observation(seq)
            self.observations.append(obs)
            return obs
        self.last_output = produced
        self.output_bytes += len(produced)
        self.sha.update(produced)
        obs = self._observation(seq)
        self.observations.append(obs)
        return obs

    def _observation(self, seq: int | None) -> dict[str, Any]:
        return {
            "seq": seq,
            "fed_bytes": self.fed_bytes,
            "output_bytes": self.output_bytes,
            "out_sha256": self.sha.hexdigest(),
            "eof": bool(self.dobj.eof) if self.error_type is None else False,
            "error_type": self.error_type,
            "error_message": self.error_message,
            "verdict": self.verdict(),
        }

    def verdict(self) -> str:
        if self.error_type is not None:
            return VERDICT_ERROR
        if self.dobj.eof:
            return VERDICT_SIGNED
        return VERDICT_INCOMPLETE

    def result(self) -> dict[str, Any]:
        return {
            "role": "consumer",
            "verdict": self.verdict(),
            "eof": bool(self.dobj.eof) if self.error_type is None else False,
            "input_bytes": self.fed_bytes,
            "output_bytes": self.output_bytes,
            "out_sha256": self.sha.hexdigest(),
            "error_type": self.error_type,
            "error_message": self.error_message,
            "chunk_size": self.chunk_size,
            "peak_rss_bytes": current_peak_rss_bytes(),
        }


def decode_bytes(data: bytes, chunk_size: int, zmodule: Any) -> dict[str, Any]:
    """Decode a complete artifact in fixed chunks (file-batch / tests)."""
    client = IncrementalClient(zmodule, chunk_size=chunk_size)
    for start in range(0, len(data), chunk_size):
        client.feed(data[start:start + chunk_size])
    result = client.result()
    result["observations"] = client.observations
    return result


# ---------------------------------------------------------------------------
# Scripted producer shared by the producer role and in-process builders
# ---------------------------------------------------------------------------


class ScriptedProducer:
    def __init__(self, zmodule: Any, scenario: dict[str, Any]):
        self.z = zmodule
        self.scenario = scenario
        self.cctx = zmodule.ZstdCompressor(level=3, write_checksum=True)
        self.cobj = self.cctx.compressobj()
        self.wire = bytearray()
        self.events: list[dict[str, Any]] = []

    def exec_step(self, step: dict[str, Any], step_index: int) -> tuple[dict[str, Any], bytes]:
        op = step["op"]
        if op == "write":
            chunk = self.cobj.compress(make_segment(step["seg"]))
        elif op == "flush_block":
            chunk = self.cobj.flush(self.z.COMPRESSOBJ_FLUSH_BLOCK)
        elif op == "frame_end":
            chunk = self.cobj.flush(self.z.COMPRESSOBJ_FLUSH_FINISH)
        else:
            raise AcceptanceError(f"unknown producer step op: {op!r}")
        self.wire.extend(chunk)
        event = {
            "step": step_index,
            "op": op,
            "chunk_bytes": len(chunk),
            "wire_offset": len(self.wire),
        }
        self.events.append(event)
        return event, bytes(chunk)


def build_capture_in_process(scenario_name: str, zmodule: Any) -> tuple[bytes, list[dict[str, Any]], bytes]:
    """Build a scenario wire in-process (used by pytest and quick checks)."""
    scenario = SCENARIOS[scenario_name]
    producer = ScriptedProducer(zmodule, scenario)
    for index, step in enumerate(scenario["steps"]):
        producer.exec_step(step, index)
    plaintext, _ = expected_plaintext(scenario)
    return bytes(producer.wire), producer.events, plaintext


# ---------------------------------------------------------------------------
# Subprocess roles (the two processes under acceptance)
# ---------------------------------------------------------------------------


def _import_z(backend: str | None = None) -> Any:
    import zstandard as z

    if backend is not None and z.backend != backend:
        raise AcceptanceError(f"backend mismatch: expected {backend}, got {z.backend}")
    return z


def role_producer(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scenario", required=True, choices=sorted(SCENARIOS))
    parser.add_argument("--backend", required=True, choices=BACKENDS)
    parser.add_argument("--capture", required=True)
    parser.add_argument("--evt-fd", required=True, type=int)
    args = parser.parse_args(argv)

    z = _import_z(args.backend)
    scenario = SCENARIOS[args.scenario]
    producer = ScriptedProducer(z, scenario)
    capture = open(args.capture, "wb")
    evt = os.fdopen(args.evt_fd, "w", encoding="utf-8", buffering=1)
    try:
        for raw_line in sys.stdin:
            command = json.loads(raw_line)
            if command.get("cmd") == "exec":
                index = int(command["step"])
                event, chunk = producer.exec_step(scenario["steps"][index], index)
                sys.stdout.buffer.write(chunk)
                sys.stdout.buffer.flush()
                capture.write(chunk)
                capture.flush()
                evt.write(json.dumps({
                    "ok": True,
                    "event": event,
                    "backend": z.backend,
                    "zstd_version": ".".join(str(v) for v in z.ZSTD_VERSION),
                }, ensure_ascii=False) + "\n")
                evt.flush()
            elif command.get("cmd") == "done":
                sys.stdout.buffer.flush()
                capture.close()
                evt.write(json.dumps({"ok": True, "done": True}) + "\n")
                evt.flush()
                return 0
    finally:
        try:
            capture.close()
        except OSError:
            pass
    return 0


def role_consumer(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--backend", required=True, choices=BACKENDS)
    parser.add_argument("--chunk-size", type=int, default=LOCKSTEP_READ_CHUNK)
    parser.add_argument("--ctrl-fd", required=True, type=int)
    args = parser.parse_args(argv)

    z = _import_z(args.backend)
    client = IncrementalClient(z, chunk_size=args.chunk_size)
    ctrl = os.fdopen(args.ctrl_fd, "r", encoding="utf-8")
    import fcntl

    flags = fcntl.fcntl(0, fcntl.F_GETFL)
    for raw_line in ctrl:
        command = json.loads(raw_line)
        if command.get("cmd") == "observe":
            fcntl.fcntl(0, fcntl.F_SETFL, flags | os.O_NONBLOCK)
            while True:
                try:
                    chunk = os.read(0, args.chunk_size)
                except BlockingIOError:
                    break
                if not chunk:
                    break
                client.feed(chunk, seq=command.get("seq"))
            obs = client.observations[-1] if client.observations else client._observation(command.get("seq"))
            sys.stdout.write("OBS " + json.dumps(obs, ensure_ascii=False) + "\n")
            sys.stdout.flush()
        elif command.get("cmd") == "finish":
            fcntl.fcntl(0, fcntl.F_SETFL, flags & ~os.O_NONBLOCK)
            while True:
                chunk = os.read(0, args.chunk_size)
                if not chunk:
                    break
                client.feed(chunk)
            result = client.result()
            result["backend"] = z.backend
            result["zstd_version"] = ".".join(str(v) for v in z.ZSTD_VERSION)
            sys.stdout.write("RESULT " + json.dumps(result, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            return 0
    return 0


def role_file_batch(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--backend", required=True, choices=BACKENDS)
    parser.add_argument("--batch", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    z = _import_z(args.backend)
    batch = json.loads(Path(args.batch).read_text(encoding="utf-8"))
    with open(args.out, "w", encoding="utf-8") as out:
        for entry in batch["cases"]:
            data = Path(entry["path"]).read_bytes()
            decoded = decode_bytes(data, int(entry["chunk_size"]), z)
            record = {
                "id": entry["id"],
                "group": entry.get("group", entry["id"]),
                "chunk_size": int(entry["chunk_size"]),
                "bytes": len(data),
                "expect": entry.get("expect"),
                **{k: decoded[k] for k in (
                    "verdict", "eof", "input_bytes", "output_bytes",
                    "out_sha256", "error_type", "error_message")},
            }
            out.write(json.dumps(record, ensure_ascii=False) + "\n")
    return 0


def role_consume_file(argv: list[str]) -> int:
    """Consume one artifact file (or stdin) in a fresh client process.

    Always exits 0; the verdict is carried in the RESULT JSON so that expected
    rejections (truncated/corrupt) are evidence rather than harness failures.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("--backend", required=True, choices=BACKENDS)
    parser.add_argument("--input", required=True)
    parser.add_argument("--chunk-size", type=int, default=LOCKSTEP_READ_CHUNK)
    parser.add_argument("--result", required=True)
    args = parser.parse_args(argv)

    z = _import_z(args.backend)
    if args.input == "-":
        data = sys.stdin.buffer.read()
    else:
        data = Path(args.input).read_bytes()
    result = decode_bytes(data, int(args.chunk_size), z)
    result["backend"] = z.backend
    result["zstd_version"] = ".".join(str(v) for v in z.ZSTD_VERSION)
    result["input_path"] = args.input
    Path(args.result).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    sys.stdout.write("RESULT " + json.dumps(result, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


def source_record_iter(mode: str, repeat: int):
    phrases = PHRASES
    if mode == "phrase":
        for cycle in range(repeat):
            for index, phrase in enumerate(phrases):
                yield f"{phrase} | cycle {cycle:06d} | #{index:03d}\n".encode("utf-8")
    elif mode == "mem":
        counter = 0
        while True:
            yield (
                f"16MiB健康短语流序号{counter:012d} 中途flush块边界与frame_end签收契约 "
                f"zstd pipe two-process acceptance {counter % 100000:05d}\n"
            ).encode("utf-8")
            counter += 1
    else:
        raise AcceptanceError(f"unknown stream mode {mode!r}")


def iter_source_chunks(mode: str, repeat: int, target_bytes: int, chunk_size: int):
    """Yield deterministic source chunks.

    For ``target_bytes > 0`` the stream is trimmed to exactly that many bytes
    (used by the 16 MiB memory probe).  For ``target_bytes == 0`` every record
    from the finite phrase iteration is emitted (used by the phrase pass).
    """
    emitted = 0
    buffer = bytearray()
    for record in source_record_iter(mode, repeat):
        buffer.extend(record)
        while len(buffer) >= chunk_size:
            if target_bytes > 0:
                take = min(chunk_size, target_bytes - emitted)
                if take <= 0:
                    return
            else:
                take = chunk_size
            chunk = bytes(buffer[:take])
            del buffer[:take]
            emitted += len(chunk)
            yield chunk
            if target_bytes > 0 and emitted >= target_bytes:
                return
    if buffer:
        if target_bytes > 0:
            take = min(len(buffer), target_bytes - emitted)
        else:
            take = len(buffer)
        if take > 0:
            chunk = bytes(buffer[:take])
            emitted += len(chunk)
            yield chunk
    if target_bytes > 0 and emitted != target_bytes:
        raise AcceptanceError(f"source produced {emitted} bytes, expected {target_bytes}")


def role_stream_producer(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", required=True, choices=("phrase", "mem"))
    parser.add_argument("--backend", required=True, choices=BACKENDS)
    parser.add_argument("--repeat", type=int, default=PHRASE_REPEAT)
    parser.add_argument("--target-bytes", type=int, default=MEM_INPUT_BYTES)
    parser.add_argument("--chunk-bytes", type=int, default=STREAM_CHUNK)
    parser.add_argument("--flush-every", type=int, default=2)
    parser.add_argument("--result", required=True)
    args = parser.parse_args(argv)

    z = _import_z(args.backend)
    if args.mode == "mem":
        target = args.target_bytes
    else:
        # Phrase mode emits exactly ``repeat`` cycles of the shipped corpus.
        target = 0
    started = time.monotonic()
    cctx = z.ZstdCompressor(level=3, write_checksum=True)
    cobj = cctx.compressobj()

    source_sha = hashlib.sha256()
    source_bytes = 0
    wire_bytes = 0
    flush_count = 0
    input_chunks = 0
    out = sys.stdout.buffer

    def emit(chunk: bytes) -> None:
        nonlocal wire_bytes
        out.write(chunk)
        wire_bytes += len(chunk)

    for chunk in iter_source_chunks(args.mode, args.repeat, target, args.chunk_bytes):
        source_sha.update(chunk)
        source_bytes += len(chunk)
        emit(cobj.compress(chunk))
        input_chunks += 1
        if input_chunks % args.flush_every == 0:
            emit(cobj.flush(z.COMPRESSOBJ_FLUSH_BLOCK))
            flush_count += 1
    emit(cobj.flush(z.COMPRESSOBJ_FLUSH_FINISH))
    flush_count += 1
    out.flush()
    elapsed = time.monotonic() - started

    result = {
        "role": "stream-producer",
        "mode": args.mode,
        "backend": z.backend,
        "zstd_version": ".".join(str(v) for v in z.ZSTD_VERSION),
        "source_bytes": source_bytes,
        "source_sha256": source_sha.hexdigest(),
        "wire_bytes": wire_bytes,
        "flush_count": flush_count,
        "input_chunks": input_chunks,
        "compress_seconds": round(elapsed, 4),
        "peak_rss_bytes": current_peak_rss_bytes(),
    }
    Path(args.result).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


def role_stream_consumer(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--backend", required=True, choices=BACKENDS)
    parser.add_argument("--chunk-bytes", type=int, default=STREAM_CHUNK)
    parser.add_argument("--feed-bytes", type=int, default=8 * 1024,
                        help="max compressed bytes handed to one decompress call; "
                             "bounds per-call output expansion")
    parser.add_argument("--out", required=True)
    parser.add_argument("--result", required=True)
    args = parser.parse_args(argv)

    z = _import_z(args.backend)
    started = time.monotonic()
    client = IncrementalClient(z, chunk_size=args.feed_bytes)
    out_handle = open(args.out, "wb")
    try:
        while True:
            chunk = os.read(0, args.chunk_bytes)
            if not chunk:
                break
            for start in range(0, len(chunk), args.feed_bytes):
                piece = chunk[start:start + args.feed_bytes]
                client.feed(piece)
                out_handle.write(client.last_output)
    finally:
        out_handle.close()
    elapsed = time.monotonic() - started
    result = client.result()
    result.update({
        "role": "stream-consumer",
        "mode": "stream",
        "zstd_version": ".".join(str(v) for v in z.ZSTD_VERSION),
        "decompress_seconds": round(elapsed, 4),
        "output_file": args.out,
    })
    Path(args.result).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    sys.stdout.write("RESULT " + json.dumps(result, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0 if result["verdict"] == VERDICT_SIGNED else 2


def role_rss_baseline(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--backend", required=True, choices=BACKENDS)
    parser.add_argument("--result", required=True)
    args = parser.parse_args(argv)

    z = _import_z(args.backend)
    cctx = z.ZstdCompressor(level=3, write_checksum=True)
    dctx = z.ZstdDecompressor()
    blob = ("短语料 RSS 基线预热 " * 4096).encode("utf-8")[: 256 * 1024]
    for _ in range(3):
        frame = cctx.compress(blob)
        restored = dctx.decompress(frame)
        assert restored == blob
    result = {
        "role": "rss-baseline",
        "backend": z.backend,
        "zstd_version": ".".join(str(v) for v in z.ZSTD_VERSION),
        "peak_rss_bytes": current_peak_rss_bytes(),
    }
    Path(args.result).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


ROLES = {
    "producer": role_producer,
    "consumer": role_consumer,
    "file-batch": role_file_batch,
    "consume-file": role_consume_file,
    "stream-producer": role_stream_producer,
    "stream-consumer": role_stream_consumer,
    "rss-baseline": role_rss_baseline,
}


def run_role(name: str, argv: list[str]) -> int:
    return ROLES[name](argv)


# ---------------------------------------------------------------------------
# Driver: lock-step two-process scenario runs
# ---------------------------------------------------------------------------


def run_lockstep(scenario_name: str, backend: str, workdir: Path) -> dict[str, Any]:
    art = workdir / "artifacts"
    logdir = workdir / "logs"
    art.mkdir(parents=True, exist_ok=True)
    logdir.mkdir(parents=True, exist_ok=True)

    cap_path = art / f"lockstep-{scenario_name}-{backend}.zst"
    prod_log = open(logdir / f"producer-{scenario_name}-{backend}.log", "wb")
    cons_log = open(logdir / f"consumer-{scenario_name}-{backend}.log", "wb")

    data_r, data_w = os.pipe()
    pcmd_r, pcmd_w = os.pipe()
    pevt_r, pevt_w = os.pipe()
    ccmd_r, ccmd_w = os.pipe()
    producer: subprocess.Popen | None = None
    consumer: subprocess.Popen | None = None

    try:
        producer = subprocess.Popen(
            [
                sys.executable, str(SCRIPT), "producer",
                "--scenario", scenario_name,
                "--backend", backend,
                "--capture", str(cap_path),
                "--evt-fd", str(pevt_w),
            ],
            stdin=pcmd_r,
            stdout=data_w,
            stderr=prod_log,
            env=role_env(backend),
            pass_fds=(pevt_w,),
            close_fds=True,
        )
        consumer = subprocess.Popen(
            [
                sys.executable, str(SCRIPT), "consumer",
                "--backend", backend,
                "--chunk-size", str(LOCKSTEP_READ_CHUNK),
                "--ctrl-fd", str(ccmd_r),
            ],
            stdin=data_r,
            stdout=subprocess.PIPE,
            stderr=cons_log,
            env=role_env(backend),
            pass_fds=(ccmd_r,),
            close_fds=True,
            text=True,
            bufsize=1,
        )
    finally:
        for fd in (data_w, data_r, pcmd_r, pevt_w, ccmd_r):
            try:
                os.close(fd)
            except OSError:
                pass

    cmd_p = os.fdopen(pcmd_w, "w", encoding="utf-8", buffering=1)
    evt_r = os.fdopen(pevt_r, "r", encoding="utf-8")
    cmd_c = os.fdopen(ccmd_w, "w", encoding="utf-8", buffering=1)

    scenario = SCENARIOS[scenario_name]
    expected_full, cumulative = expected_plaintext(scenario)
    boundaries: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    backend_info: dict[str, Any] = {}
    ended_by = "close"
    producer_rc: int | None = None
    consumer_rc: int | None = None
    final: dict[str, Any] = {}

    try:
        for index, step in enumerate(scenario["steps"]):
            cmd_p.write(json.dumps({"cmd": "exec", "step": index}) + "\n")
            cmd_p.flush()
            reply = read_json_line(evt_r)
            if not reply.get("ok"):
                raise AcceptanceError(f"{scenario_name}/{backend}: producer bad reply {reply!r}")
            event = reply["event"]
            events.append(event)
            backend_info = {
                "backend": reply.get("backend"),
                "zstd_version": reply.get("zstd_version"),
            }
            if step["op"] in ("flush_block", "frame_end"):
                cmd_c.write(json.dumps({"cmd": "observe", "seq": index}) + "\n")
                cmd_c.flush()
                obs = read_prefixed_text_line(consumer.stdout, "OBS ")  # type: ignore[arg-type]
                boundaries.append({
                    "step": index,
                    "op": step["op"],
                    "wire_offset": event["wire_offset"],
                    "chunk_bytes": event["chunk_bytes"],
                    "expected_plaintext": cumulative[index],
                    "obs": obs,
                })

        if scenario["ending"] == "abort":
            producer.kill()
            producer_rc = producer.wait(timeout=15)
            ended_by = "sigkill"
        else:
            cmd_p.write(json.dumps({"cmd": "done"}) + "\n")
            cmd_p.flush()
            read_json_line(evt_r)
            producer_rc = producer.wait(timeout=15)
            ended_by = "close"

        cmd_c.write(json.dumps({"cmd": "finish"}) + "\n")
        cmd_c.flush()
        final = read_prefixed_text_line(consumer.stdout, "RESULT ")  # type: ignore[arg-type]
        consumer_rc = consumer.wait(timeout=15)
    finally:
        for handle in (cmd_p, evt_r, cmd_c):
            try:
                handle.close()
            except OSError:
                pass
        for process in (producer, consumer):
            if process is not None and process.poll() is None:
                try:
                    process.kill()
                except OSError:
                    pass
        prod_log.close()
        cons_log.close()

    capture = cap_path.read_bytes() if cap_path.exists() else b""
    wire_info = parse_zstd_wire(capture)
    return {
        "scenario": scenario_name,
        "title": scenario["title"],
        "backend": backend,
        "ending": scenario["ending"],
        "ended_by": ended_by,
        "producer_returncode": producer_rc,
        "consumer_returncode": consumer_rc,
        "boundaries": boundaries,
        "events": events,
        "final": final,
        "wire": {"bytes": len(capture), "sha256": sha256_hex(capture), **wire_info},
        "capture": str(cap_path),
        "expected_full_sha256": sha256_hex(expected_full),
        "expected_full_bytes": len(expected_full),
        "backend_info": backend_info,
        "checks": [],
        "passed": False,
    }


def evaluate_lockstep(run: dict[str, Any]) -> bool:
    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    wire = run["wire"]
    final = run["final"]
    zero_byte_transport = wire["bytes"] == 0
    if zero_byte_transport:
        add(
            f"{run['scenario']}/{run['backend']}: empty block flush emits zero wire bytes "
            "(no frame at all)",
            not wire["magic_ok"] and wire["block_count"] == 0,
            f"wire_bytes={wire['bytes']} magic_ok={wire['magic_ok']}",
        )
    else:
        add(
            f"{run['scenario']}/{run['backend']}: zstd magic and frame parse",
            wire["magic_ok"] and wire.get("parse_error") is None,
            f"magic_ok={wire['magic_ok']} blocks={wire['block_count']} "
            f"checksum={wire['content_checksum']} parse_error={wire.get('parse_error')}",
        )

    flush_rows = [b for b in run["boundaries"] if b["op"] == "flush_block"]
    for row in run["boundaries"]:
        obs = row["obs"]
        if row["op"] == "flush_block":
            readable = (
                obs.get("error_type") is None
                and obs.get("output_bytes") == row["expected_plaintext"]
                and obs.get("eof") is False
            )
            add(
                f"{run['scenario']}/{run['backend']}: flush step {row['step']} "
                "prefix incrementally readable, frame open",
                readable,
                f"wire_offset={row['wire_offset']} out={obs.get('output_bytes')} "
                f"expected={row['expected_plaintext']} eof={obs.get('eof')} "
                f"error={obs.get('error_type')}",
            )
            if row["wire_offset"] == 0:
                add(
                    f"{run['scenario']}/{run['backend']}: empty flush boundary emits no block",
                    row["chunk_bytes"] == 0,
                    f"chunk_bytes={row['chunk_bytes']} wire_offset={row['wire_offset']}",
                )
            else:
                aligned = row["wire_offset"] in wire["block_ends"]
                add(
                    f"{run['scenario']}/{run['backend']}: flush offset {row['wire_offset']} "
                    "lands on a complete block boundary",
                    aligned,
                    f"block_ends={wire['block_ends']}",
                )
        else:
            complete_at_end = (
                obs.get("error_type") is None
                and obs.get("output_bytes") == row["expected_plaintext"]
                and obs.get("eof") is True
            )
            add(
                f"{run['scenario']}/{run['backend']}: frame-end step {row['step']} "
                "consumes the complete object",
                complete_at_end,
                f"wire_offset={row['wire_offset']} out={obs.get('output_bytes')} "
                f"expected={row['expected_plaintext']} eof={obs.get('eof')}",
            )

    content_match = (
        final.get("output_bytes") == run["expected_full_bytes"]
        and final.get("out_sha256") == run["expected_full_sha256"]
    )
    if run["ending"] == "complete":
        add(
            f"{run['scenario']}/{run['backend']}: honest client signs off only at frame end",
            final.get("verdict") == VERDICT_SIGNED
            and final.get("eof") is True
            and final.get("error_type") is None
            and content_match,
            f"verdict={final.get('verdict')} eof={final.get('eof')} "
            f"out={final.get('output_bytes')}/{run['expected_full_bytes']} "
            f"sha_match={final.get('out_sha256') == run['expected_full_sha256']}",
        )
        add(
            f"{run['scenario']}/{run['backend']}: producer closes cleanly",
            run["producer_returncode"] == 0 and run["consumer_returncode"] == 0,
            f"producer_rc={run['producer_returncode']} consumer_rc={run['consumer_returncode']}",
        )
    else:
        add(
            f"{run['scenario']}/{run['backend']}: lost/tail stream is never signed off",
            final.get("verdict") == VERDICT_INCOMPLETE and final.get("eof") is False,
            f"verdict={final.get('verdict')} eof={final.get('eof')} "
            f"error={final.get('error_type')}",
        )
        add(
            f"{run['scenario']}/{run['backend']}: producer process is lost (SIGKILL)",
            run["ended_by"] == "sigkill" and run["producer_returncode"] == -9,
            f"ended_by={run['ended_by']} producer_rc={run['producer_returncode']}",
        )
        if flush_rows:
            last = flush_rows[-1]
            last_obs = last["obs"]
            add(
                f"{run['scenario']}/{run['backend']}: last flushed segment readable but "
                "object completion absent",
                last_obs.get("output_bytes") == last["expected_plaintext"]
                and last_obs.get("eof") is False,
                f"last_flush_out={last_obs.get('output_bytes')} "
                f"expected={last['expected_plaintext']} eof={last_obs.get('eof')}",
            )

    run["checks"] = checks
    run["passed"] = all(check["ok"] for check in checks)
    return run["passed"]


# ---------------------------------------------------------------------------
# Driver: adversarial byte-stream matrix (separate consumer processes)
# ---------------------------------------------------------------------------


def build_adversarial_spec(backend: str, runs: dict[tuple[str, str], dict[str, Any]],
                           workdir: Path) -> tuple[Path, list[dict[str, Any]]]:
    adv = workdir / "adversarial" / backend
    adv.mkdir(parents=True, exist_ok=True)
    healthy = runs[("write_after_flush", backend)]
    empty_run = runs[("empty_close", backend)]
    cap = Path(healthy["capture"]).read_bytes()
    empty_frame = Path(empty_run["capture"]).read_bytes()
    events = healthy["events"]
    last_flush = [e for e in events if e["op"] == "flush_block"][-1]
    wire = healthy["wire"]
    header_len = int(wire["header_length"])
    first_block_end = int(wire["block_ends"][0])
    mid_cut = header_len + 3 + max(1, (first_block_end - header_len - 3) // 2)

    cases: list[dict[str, Any]] = []

    def add(cid: str, data: bytes, expect: str, group: str | None = None,
            chunk_size: int = LOCKSTEP_READ_CHUNK) -> None:
        path = adv / f"{cid}.bin"
        path.write_bytes(data)
        cases.append({
            "id": cid,
            "path": str(path),
            "chunk_size": chunk_size,
            "expect": expect,
            "group": group or cid,
            "bytes": len(data),
        })

    add("lost-last-segment", cap[:last_flush["wire_offset"]], VERDICT_INCOMPLETE,
        "lost-last-segment")
    for cut in range(1, 8):
        add(f"tail-missing-{cut}", cap[:-cut], VERDICT_INCOMPLETE, "tail-missing")
    add("tail-missing-8", cap[:-8], "not_signed", "tail-missing")
    add("mid-block-cut", cap[:mid_cut], "not_signed", "mid-block-cut")

    corrupt_payload = bytearray(cap)
    corrupt_payload[header_len + 6] ^= 0xFF
    add("corrupt-payload", bytes(corrupt_payload), VERDICT_ERROR, "corrupt-payload")

    corrupt_checksum = bytearray(cap)
    corrupt_checksum[-1] ^= 0xFF
    add("corrupt-checksum", bytes(corrupt_checksum), VERDICT_ERROR, "corrupt-checksum")

    add("garbage-magic", b"this is definitely not a zstd frame" * 4, VERDICT_ERROR, "garbage")
    add("zero-bytes", b"", VERDICT_INCOMPLETE, "zero-bytes")
    add("empty-valid-frame", empty_frame, VERDICT_SIGNED, "empty-valid")
    add("empty-frame-missing-checksum-byte", empty_frame[:-1], VERDICT_INCOMPLETE, "empty-trunc")
    add("empty-frame-no-checksum-footer", empty_frame[:9], VERDICT_INCOMPLETE, "empty-trunc")

    # Read-granularity stability for the pivotal cases.
    gran_targets = [
        ("lost-last-segment", cap[:last_flush["wire_offset"]], VERDICT_INCOMPLETE, "lost-last-segment"),
        ("corrupt-payload", bytes(corrupt_payload), VERDICT_ERROR, "corrupt-payload"),
        ("empty-frame-missing-checksum-byte", empty_frame[:-1], VERDICT_INCOMPLETE, "empty-trunc"),
        ("empty-valid-frame", empty_frame, VERDICT_SIGNED, "empty-valid"),
    ]
    for cid, data, expect, group in gran_targets:
        for chunk in (1, STREAM_CHUNK):
            add(f"{cid}__chunk{chunk}", data, expect, group, chunk_size=chunk)

    spec_path = workdir / "adversarial" / f"batch-{backend}.json"
    spec_path.write_text(json.dumps({"backend": backend, "cases": cases}, ensure_ascii=False),
                         encoding="utf-8")
    return spec_path, cases


def run_adversarial_batch(backend: str, spec_path: Path, workdir: Path) -> list[dict[str, Any]]:
    logdir = workdir / "logs"
    logdir.mkdir(parents=True, exist_ok=True)
    out_path = workdir / "adversarial" / f"results-{backend}.jsonl"
    log_handle = open(logdir / f"file-batch-{backend}.log", "wb")
    try:
        completed = subprocess.run(
            [sys.executable, str(SCRIPT), "file-batch",
             "--backend", backend, "--batch", str(spec_path), "--out", str(out_path)],
            env=role_env(backend), stdout=log_handle, stderr=subprocess.STDOUT,
            timeout=180, check=False,
        )
    finally:
        log_handle.close()
    if completed.returncode != 0:
        raise AcceptanceError(
            f"adversarial batch for {backend} failed rc={completed.returncode}; "
            f"see {logdir / f'file-batch-{backend}.log'}"
        )
    return [json.loads(line) for line in out_path.read_text(encoding="utf-8").splitlines() if line.strip()]


def evaluate_adversarial(records: list[dict[str, Any]], cases: list[dict[str, Any]]) -> tuple[bool, list[dict[str, Any]]]:
    expected_by_id = {case["id"]: case for case in cases}
    checks: list[dict[str, Any]] = []
    groups: dict[str, list[dict[str, Any]]] = {}
    all_ok = True

    for record in records:
        case = expected_by_id.get(record["id"], {})
        expect = case.get("expect")
        verdict = record.get("verdict")
        if expect == "not_signed":
            ok = verdict != VERDICT_SIGNED
            detail = f"verdict={verdict} (must not be signed)"
        else:
            ok = verdict == expect
            detail = f"verdict={verdict} expected={expect} error={record.get('error_type')}"
        checks.append({"id": record["id"], "ok": ok, "detail": detail,
                       "chunk_size": record.get("chunk_size"),
                       "error_type": record.get("error_type")})
        all_ok = all_ok and ok
        groups.setdefault(record["group"], []).append(record)

    for group, members in groups.items():
        verdicts = {member["verdict"] for member in members}
        stable = len(verdicts) == 1
        checks.append({"id": f"granularity-group:{group}", "ok": stable,
                       "detail": f"verdicts_by_chunk={sorted(verdicts)} members={len(members)}"})
        all_ok = all_ok and stable
    return all_ok, checks


# ---------------------------------------------------------------------------
# Driver: several independent clients + naive flush-sign-off contrast
# ---------------------------------------------------------------------------


FANOUT_CLIENTS = (("client-gran1", 1), ("client-gran4096", LOCKSTEP_READ_CHUNK),
                  ("client-gran65536", STREAM_CHUNK))


def run_multi_client_fanout(runs: dict[tuple[str, str], dict[str, Any]],
                            workdir: Path) -> dict[str, Any]:
    """Three independent client processes read the same object bytes.

    Uses the healthy ``multi_flush`` capture and the byte-exact lost-tail
    artifact, each consumed by three fresh processes at different read
    granularities.  A second part reconstructs the buggy "sign off on first
    flush" policy from the real lock-step observations and shows it would
    deliver only a prefix.
    """
    fan_dir = workdir / "fanout"
    fan_dir.mkdir(parents=True, exist_ok=True)
    log_dir = workdir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    checks: list[dict[str, Any]] = []
    gate: dict[str, Any] = {
        "pass": True, "clients": [], "naive_contrast": [], "checks": checks,
    }

    def record_check(name: str, ok: bool, detail: str) -> None:
        checks.append({"scope": "fanout", "name": name, "ok": bool(ok), "detail": detail})
        gate["pass"] = gate["pass"] and bool(ok)

    for backend in BACKENDS:
        healthy_path = Path(runs[("multi_flush", backend)]["capture"])
        truncated_path = workdir / "adversarial" / backend / "lost-last-segment.bin"
        artifacts = [
            ("healthy-object", healthy_path, VERDICT_SIGNED),
            ("lost-last-segment", truncated_path, VERDICT_INCOMPLETE),
        ]
        for label, artifact_path, expected_verdict in artifacts:
            client_results = []
            for client_id, chunk_size in FANOUT_CLIENTS:
                result_path = fan_dir / f"{backend}-{label}-{client_id}.json"
                log_path = log_dir / f"consume-{backend}-{label}-{client_id}.log"
                with open(log_path, "wb") as log_handle:
                    completed = subprocess.run(
                        [
                            sys.executable, str(SCRIPT), "consume-file",
                            "--backend", backend,
                            "--input", str(artifact_path),
                            "--chunk-size", str(chunk_size),
                            "--result", str(result_path),
                        ],
                        env=role_env(backend), stdout=log_handle, stderr=subprocess.STDOUT,
                        timeout=180, check=False,
                    )
                if completed.returncode != 0 or not result_path.exists():
                    raise AcceptanceError(
                        f"fanout client {client_id} failed for {backend}/{label} "
                        f"rc={completed.returncode}; see {log_path}"
                    )
                result = json.loads(result_path.read_text(encoding="utf-8"))
                client_results.append({
                    "client": client_id,
                    "chunk_size": chunk_size,
                    "verdict": result["verdict"],
                    "output_bytes": result["output_bytes"],
                    "out_sha256": result["out_sha256"],
                })
            verdicts = {item["verdict"] for item in client_results}
            shas = {item["out_sha256"] for item in client_results}
            lengths = {item["output_bytes"] for item in client_results}
            all_correct = verdicts == {expected_verdict}
            identical = len(shas) == 1 and len(lengths) == 1
            record_check(
                f"fanout/{backend}/{label}: 3 independent clients agree "
                f"on {expected_verdict}",
                all_correct and identical,
                f"verdicts={sorted(verdicts)} bytes={sorted(lengths)} "
                f"sha_uniform={len(shas) == 1}",
            )
            gate["clients"].append({
                "backend": backend, "artifact": label,
                "expected_verdict": expected_verdict,
                "clients": client_results,
                "all_correct": all_correct, "identical_content": identical,
            })

        # Naive policy: a client that signs the object at the first block flush.
        for scenario_name in ("multi_flush", "write_after_flush", "lost_tail"):
            run = runs[(scenario_name, backend)]
            first_flush = next(
                row for row in run["boundaries"] if row["op"] == "flush_block"
            )
            obs = first_flush["obs"]
            naive = {
                "policy": "sign_off_on_first_flush",
                "scenario": scenario_name,
                "backend": backend,
                "signed_at_step": first_flush["step"],
                "wire_offset": first_flush["wire_offset"],
                "delivered_bytes": obs.get("output_bytes"),
                "delivered_sha256": obs.get("out_sha256"),
                "full_bytes": run["expected_full_bytes"],
                "full_sha256": run["expected_full_sha256"],
                "naive_verdict": VERDICT_SIGNED,
            }
            honest_full = {
                "bytes": run["expected_full_bytes"],
                "sha256": run["expected_full_sha256"],
                "honest_signoff": "frame_end",
            }
            hazard = (
                naive["delivered_bytes"] != honest_full["bytes"]
                or naive["delivered_sha256"] != honest_full["sha256"]
            )
            naive["hazard_demonstrated"] = hazard
            gate["naive_contrast"].append(naive)
            record_check(
                f"naive-contrast/{scenario_name}/{backend}: flush-only sign-off "
                "would deliver only a prefix",
                hazard,
                f"naive_delivered={naive['delivered_bytes']}B vs full="
                f"{honest_full['bytes']}B at wire_offset={naive['wire_offset']}; "
                "honest client signs only at frame_end",
            )

    return gate


# ---------------------------------------------------------------------------
# Driver: continuous two-process stream (phrase timing + 16 MiB RSS)
# ---------------------------------------------------------------------------


def run_stream_pair(mode: str, backend: str, workdir: Path,
                    repeat: int = PHRASE_REPEAT) -> dict[str, Any]:
    logdir = workdir / "logs"
    logdir.mkdir(parents=True, exist_ok=True)
    prod_result = workdir / f"{mode}-producer-{backend}.json"
    cons_result = workdir / f"{mode}-consumer-{backend}.json"
    output_path = workdir / f"{mode}-output-{backend}.bin"
    prod_log = open(logdir / f"stream-producer-{mode}-{backend}.log", "wb")
    cons_log = open(logdir / f"stream-consumer-{mode}-{backend}.log", "wb")

    data_r, data_w = os.pipe()
    producer: subprocess.Popen | None = None
    consumer: subprocess.Popen | None = None
    started = time.monotonic()
    try:
        producer = subprocess.Popen(
            [
                sys.executable, str(SCRIPT), "stream-producer",
                "--mode", mode, "--backend", backend,
                "--repeat", str(repeat),
                "--chunk-bytes", str(STREAM_CHUNK),
                "--flush-every", "2",
                "--result", str(prod_result),
            ],
            stdout=data_w, stderr=prod_log, env=role_env(backend), close_fds=True,
        )
        os.close(data_w)
        consumer = subprocess.Popen(
            [
                sys.executable, str(SCRIPT), "stream-consumer",
                "--backend", backend,
                "--chunk-bytes", str(STREAM_CHUNK),
                "--out", str(output_path),
                "--result", str(cons_result),
            ],
            stdin=data_r, stdout=subprocess.PIPE, stderr=cons_log,
            env=role_env(backend), close_fds=True, text=True, bufsize=1,
        )
        os.close(data_r)
        result_line = consumer.stdout.readline()  # type: ignore[union-attr]
        consumer_rc = consumer.wait(timeout=180)
        producer_rc = producer.wait(timeout=180)
    finally:
        for fd in (data_w, data_r):
            try:
                os.close(fd)
            except OSError:
                pass
        for process in (producer, consumer):
            if process is not None and process.poll() is None:
                try:
                    process.kill()
                except OSError:
                    pass
        prod_log.close()
        cons_log.close()

    wall = time.monotonic() - started
    producer_data = json.loads(prod_result.read_text(encoding="utf-8")) if prod_result.exists() else {}
    consumer_data = json.loads(cons_result.read_text(encoding="utf-8")) if cons_result.exists() else {}
    if not consumer_data and result_line.startswith("RESULT "):
        consumer_data = json.loads(result_line[len("RESULT "):])
    return {
        "mode": mode,
        "backend": backend,
        "wall_seconds": round(wall, 4),
        "producer_returncode": producer_rc,
        "consumer_returncode": consumer_rc,
        "producer": producer_data,
        "consumer": consumer_data,
    }


def run_phrase_gate(workdir: Path) -> dict[str, Any]:
    gate: dict[str, Any] = {"pass": True, "limit_seconds": PHRASE_PASS_LIMIT_SECONDS, "backends": {}}
    for backend in BACKENDS:
        pair = run_stream_pair("phrase", backend, workdir)
        prod = pair["producer"]
        cons = pair["consumer"]
        sha_match = cons.get("out_sha256") == prod.get("source_sha256")
        content_ok = (
            cons.get("verdict") == VERDICT_SIGNED
            and cons.get("output_bytes") == prod.get("source_bytes")
            and sha_match
        )
        timed = pair["wall_seconds"] < PHRASE_PASS_LIMIT_SECONDS
        ok = content_ok and timed and pair["consumer_returncode"] == 0
        gate["backends"][backend] = {
            "wall_seconds": pair["wall_seconds"],
            "limit_seconds": PHRASE_PASS_LIMIT_SECONDS,
            "source_bytes": prod.get("source_bytes"),
            "wire_bytes": prod.get("wire_bytes"),
            "flush_count": prod.get("flush_count"),
            "output_bytes": cons.get("output_bytes"),
            "sha256_match": sha_match,
            "verdict": cons.get("verdict"),
            "pass": ok,
        }
        gate["pass"] = gate["pass"] and ok
    return gate


def run_rss_gate(workdir: Path) -> dict[str, Any]:
    rss_dir = workdir / "rss"
    rss_dir.mkdir(parents=True, exist_ok=True)
    gate: dict[str, Any] = {
        "pass": True,
        "input_bytes": MEM_INPUT_BYTES,
        "limit_extra_rss_bytes": RSS_EXTRA_LIMIT_BYTES,
        "limit_extra_rss_mib": RSS_EXTRA_LIMIT_BYTES / (1024 * 1024),
        "backends": {},
    }
    for backend in BACKENDS:
        baseline_path = rss_dir / f"baseline-{backend}.json"
        log_path = workdir / "logs" / f"rss-baseline-{backend}.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with open(log_path, "wb") as log_handle:
            completed = subprocess.run(
                [sys.executable, str(SCRIPT), "rss-baseline",
                 "--backend", backend, "--result", str(baseline_path)],
                env=role_env(backend), stdout=log_handle, stderr=subprocess.STDOUT,
                timeout=120, check=False,
            )
        if completed.returncode != 0 or not baseline_path.exists():
            raise AcceptanceError(f"rss baseline failed for {backend} rc={completed.returncode}")
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        pair = run_stream_pair("mem", backend, rss_dir)
        cons = pair["consumer"]
        prod = pair["producer"]
        baseline_rss = int(baseline["peak_rss_bytes"])
        consumer_rss = int(cons.get("peak_rss_bytes", 0))
        producer_rss = int(prod.get("peak_rss_bytes", 0))
        extra_consumer = consumer_rss - baseline_rss
        sha_match = cons.get("out_sha256") == prod.get("source_sha256")
        bytes_ok = cons.get("output_bytes") == MEM_INPUT_BYTES and prod.get("source_bytes") == MEM_INPUT_BYTES
        ok = extra_consumer < RSS_EXTRA_LIMIT_BYTES and sha_match and bytes_ok and cons.get("verdict") == VERDICT_SIGNED
        gate["backends"][backend] = {
            "baseline_rss_mib": round(baseline_rss / (1024 * 1024), 3),
            "consumer_peak_rss_mib": round(consumer_rss / (1024 * 1024), 3),
            "producer_peak_rss_mib": round(producer_rss / (1024 * 1024), 3),
            "extra_consumer_rss_bytes": extra_consumer,
            "extra_consumer_rss_mib": round(extra_consumer / (1024 * 1024), 3),
            "wire_bytes": prod.get("wire_bytes"),
            "source_sha256": prod.get("source_sha256"),
            "output_sha256": cons.get("out_sha256"),
            "sha256_match": sha_match,
            "bytes_ok": bytes_ok,
            "pass": ok,
        }
        gate["pass"] = gate["pass"] and ok
    return gate


def cmd_rss_check(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workdir", default=str(VERIFY_DIR / "acceptance-artifacts" / "rss-check"))
    parser.add_argument("--report", default="")
    args = parser.parse_args(argv)
    workdir = Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    gate = run_rss_gate(workdir)
    payload = {"question_id": QUESTION_ID, "gate": gate}
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    print(text)
    if args.report:
        Path(args.report).write_text(text, encoding="utf-8")
    return 0 if gate["pass"] else 1


# ---------------------------------------------------------------------------
# Backend comparison and report assembly
# ---------------------------------------------------------------------------


def build_backend_comparison(runs: dict[tuple[str, str], dict[str, Any]],
                             adv_records: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    scenario_rows: list[dict[str, Any]] = []
    all_match = True
    for name in SCENARIOS:
        by_backend = {b: runs[(name, b)] for b in BACKENDS}
        wire = {b: by_backend[b]["wire"] for b in BACKENDS}
        bytes_equal = wire["cext"]["bytes"] == wire["cffi"]["bytes"]
        sha_equal = wire["cext"]["sha256"] == wire["cffi"]["sha256"]
        state_match = True
        state_details = []
        for c_e, c_f in zip(by_backend["cext"]["boundaries"], by_backend["cffi"]["boundaries"]):
            oe = (c_e["obs"].get("output_bytes"), c_e["obs"].get("eof"), c_e["obs"].get("verdict"))
            of = (c_f["obs"].get("output_bytes"), c_f["obs"].get("eof"), c_f["obs"].get("verdict"))
            if oe != of:
                state_match = False
            state_details.append({"step": c_e["step"], "cext": oe, "cffi": of})
        verdict_match = (
            by_backend["cext"]["final"].get("verdict") == by_backend["cffi"]["final"].get("verdict")
            and by_backend["cext"]["final"].get("out_sha256") == by_backend["cffi"]["final"].get("out_sha256")
        )
        match = bytes_equal and sha_equal and state_match and verdict_match
        all_match = all_match and match
        scenario_rows.append({
            "scenario": name,
            "wire_bytes": {b: wire[b]["bytes"] for b in BACKENDS},
            "wire_sha256": {b: wire[b]["sha256"] for b in BACKENDS},
            "bytes_equal": bytes_equal,
            "wire_byte_identical": sha_equal,
            "state_match": state_match,
            "final_verdict": {b: by_backend[b]["final"].get("verdict") for b in BACKENDS},
            "decoded_sha_match": verdict_match,
            "boundary_states": state_details,
            "match": match,
        })

    adv_parity = True
    adv_detail = []
    cext_by_key = {
        (r["id"].split("__chunk")[0], r["chunk_size"]): r for r in adv_records.get("cext", [])
    }
    cffi_by_key = {
        (r["id"].split("__chunk")[0], r["chunk_size"]): r for r in adv_records.get("cffi", [])
    }
    for key in sorted(set(cext_by_key) | set(cffi_by_key)):
        left = cext_by_key.get(key)
        right = cffi_by_key.get(key)
        if left is None or right is None:
            adv_parity = False
            adv_detail.append({"key": key, "match": False, "reason": "missing record"})
            continue
        same = (
            left["verdict"] == right["verdict"]
            and left.get("error_type") == right.get("error_type")
            and left["output_bytes"] == right["output_bytes"]
            and left["out_sha256"] == right["out_sha256"]
        )
        adv_parity = adv_parity and same
        adv_detail.append({"key": list(key), "match": same,
                            "cext_verdict": left["verdict"], "cffi_verdict": right["verdict"]})
    all_match = all_match and adv_parity
    return {"scenarios": scenario_rows, "adversarial_parity": adv_parity,
            "adversarial_detail": adv_detail, "all_match": all_match}


def run_acceptance(scale: str, workdir: Path) -> dict[str, Any]:
    started = time.monotonic()
    workdir.mkdir(parents=True, exist_ok=True)

    runs: dict[tuple[str, str], dict[str, Any]] = {}
    functional_checks: list[dict[str, Any]] = []
    functional_pass = True
    for scenario_name in SCENARIOS:
        for backend in BACKENDS:
            run = run_lockstep(scenario_name, backend, workdir)
            passed = evaluate_lockstep(run)
            runs[(scenario_name, backend)] = run
            functional_pass = functional_pass and passed
            for check in run["checks"]:
                functional_checks.append({
                    "scenario": scenario_name, "backend": backend, **check,
                })

    adv_records: dict[str, list[dict[str, Any]]] = {}
    adv_checks: list[dict[str, Any]] = []
    adversarial_pass = True
    adv_case_meta: dict[str, list[dict[str, Any]]] = {}
    for backend in BACKENDS:
        spec_path, cases = build_adversarial_spec(backend, runs, workdir)
        records = run_adversarial_batch(backend, spec_path, workdir)
        ok, checks = evaluate_adversarial(records, cases)
        adv_records[backend] = records
        adv_case_meta[backend] = cases
        adversarial_pass = adversarial_pass and ok
        for check in checks:
            adv_checks.append({"backend": backend, **check})

    comparison = build_backend_comparison(runs, adv_records)

    fanout_gate = run_multi_client_fanout(runs, workdir)
    fanout_checks = fanout_gate["checks"]

    phrase_gate = run_phrase_gate(workdir)
    rss_gate = run_rss_gate(workdir) if scale == "full" else {
        "pass": True, "skipped": True, "reason": "run with scale=full or `rss-check`"
    }

    all_checks = functional_checks + adv_checks + fanout_checks
    total_checks = len(all_checks)
    failed_checks = [c for c in all_checks if not c["ok"]]
    gates = {
        "functional_two_process": {"pass": functional_pass, "checks": len(functional_checks)},
        "adversarial_rejection": {"pass": adversarial_pass, "checks": len(adv_checks)},
        "backend_parity": {"pass": comparison["all_match"]},
        "multi_client_fanout": fanout_gate,
        "phrase_corpus_10s": {"pass": phrase_gate["pass"], **phrase_gate},
        "rss_16m_12mib": rss_gate,
    }
    all_pass = (
        functional_pass
        and adversarial_pass
        and comparison["all_match"]
        and fanout_gate["pass"]
        and phrase_gate["pass"]
        and bool(rss_gate.get("pass", True))
    )

    backend_versions: dict[str, str] = {}
    for backend in BACKENDS:
        info = runs[("multi_flush", backend)].get("backend_info", {})
        backend_versions[backend] = info.get("zstd_version", "unknown")

    report = {
        "question_id": QUESTION_ID,
        "title": "中途 flush 与真正结束的线格式差异 — 双进程验收",
        "generated_at_utc": utc_now(),
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "python": sys.version.split()[0],
        "python_executable": sys.executable,
        "platform": platform.platform(),
        "scale": scale,
        "thresholds": {
            "mem_input_bytes": MEM_INPUT_BYTES,
            "rss_extra_limit_bytes": RSS_EXTRA_LIMIT_BYTES,
            "phrase_pass_limit_seconds": PHRASE_PASS_LIMIT_SECONDS,
            "phrase_repeat_cycles": PHRASE_REPEAT,
        },
        "backend_versions": backend_versions,
        "semantic_contract": {
            "incrementally_readable": "After each ZSTD_e_flush block boundary, all plaintext "
                                      "written before the flush is decodable from the prefix; "
                                      "decompressobj.eof stays false.",
            "sign_off_moment": "Only after ZSTD_e_end / FLUSH_FRAME is consumed: "
                               "ZstdDecompressionObj.eof becomes true and the content checksum "
                               "is verified. That is the sole complete-object sign-off moment.",
            "error_policy": "ZstdError (corruption/checksum/bad magic) and transport EOF with "
                             "eof false are both rejected; flush alone never signs the object.",
        },
        "gates": gates,
        "scenarios": [
            {
                "scenario": name,
                "title": SCENARIOS[name]["title"],
                "ending": SCENARIOS[name]["ending"],
                "runs": [
                    {
                        "backend": b,
                        "passed": runs[(name, b)]["passed"],
                        "ended_by": runs[(name, b)]["ended_by"],
                        "producer_returncode": runs[(name, b)]["producer_returncode"],
                        "final_verdict": runs[(name, b)]["final"].get("verdict"),
                        "final_eof": runs[(name, b)]["final"].get("eof"),
                        "wire_bytes": runs[(name, b)]["wire"]["bytes"],
                        "wire_sha256": runs[(name, b)]["wire"]["sha256"],
                        "wire_block_ends": runs[(name, b)]["wire"]["block_ends"],
                        "wire_content_checksum": runs[(name, b)]["wire"]["content_checksum"],
                        "capture": runs[(name, b)]["capture"],
                        "boundaries": runs[(name, b)]["boundaries"],
                        "checks": runs[(name, b)]["checks"],
                    }
                    for b in BACKENDS
                ],
            }
            for name in SCENARIOS
        ],
        "adversarial": adv_records,
        "adversarial_checks": adv_checks,
        "backend_comparison": comparison,
        "summary": {
            "total_checks": total_checks,
            "passed_checks": total_checks - len(failed_checks),
            "failed_checks": len(failed_checks),
            "failed": [{"scope": c.get("scenario") or c.get("backend") or c.get("id"),
                        "name": c.get("name") or c.get("id"), "detail": c.get("detail")}
                       for c in failed_checks],
            "all_pass": all_pass,
        },
    }
    return report


def console_summary(report: dict[str, Any]) -> str:
    lines = [
        f"[{QUESTION_ID}] zstd flush/frame-end two-process acceptance",
        f"generated {report['generated_at_utc']} on {report['platform']} "
        f"(Python {report['python']}, {report['elapsed_seconds']}s)",
    ]
    for key, gate in report["gates"].items():
        if isinstance(gate, dict) and "pass" in gate:
            if gate.get("skipped"):
                mark = "SKIP"
            else:
                mark = "PASS" if gate["pass"] else "FAIL"
            lines.append(f"  gate {key}: {mark}")
    summary = report["summary"]
    lines.append(
        f"checks {summary['passed_checks']}/{summary['total_checks']} passed; "
        f"all_pass={summary['all_pass']}"
    )
    for failure in summary["failed"][:20]:
        lines.append(f"  FAIL {failure['scope']} {failure['name']}: {failure['detail']}")
    return "\n".join(lines)


def render_markdown(report: dict[str, Any]) -> str:
    out: list[str] = []
    out.append(f"# zstd 中途 flush 与真正结束 — 双进程验收报告 ({QUESTION_ID})")
    out.append("")
    out.append(f"- 生成时间(UTC): {report['generated_at_utc']}")
    out.append(f"- 环境: {report['platform']} / Python {report['python']}")
    out.append(f"- 后端 zstd 版本: " + ", ".join(f"`{b}`={v}" for b, v in report["backend_versions"].items()))
    out.append(f"- 总耗时: {report['elapsed_seconds']}s; 检查项: "
                f"{report['summary']['passed_checks']}/{report['summary']['total_checks']} 通过")
    verdict = "✅ 全部通过" if report["summary"]["all_pass"] else "❌ 存在失败项"
    out.append(f"- 结论: **{verdict}**")
    out.append("")
    out.append("## 语义判定（验收结论）")
    out.append("")
    out.append("1. **哪一段可增量读取**：每次 `ZSTD_e_flush`（`COMPRESSOBJ_FLUSH_BLOCK` / writer `FLUSH_BLOCK`）")
    out.append("   都会结束当前块并把已缓冲正文作为完整非最后块写出；消费端在该边界后可用流式解压对象读出")
    out.append("   截至该边界的全部明文前缀，`eof=False`、无异常。报告边界表逐行给出 `wire_offset` 与")
    out.append("   `output_bytes == expected_plaintext`，且刷新偏移与线格式块结束偏移一致。")
    out.append("2. **哪一刻能签收完整对象**：只有执行 `ZSTD_e_end`（`COMPRESSOBJ_FLUSH_FINISH` / writer")
    out.append("   `FLUSH_FRAME` / `close()`）并消费到帧尾（最后块标志 + 4 字节内容校验和）后，")
    out.append("   `ZstdDecompressionObj.eof` 才为真；启用 checksum 时校验和不匹配会直接抛 `ZstdError`。")
    out.append("   此刻且仅此刻客户端可把对象标记为 `complete_signed_off`。")
    out.append("3. **错误流不能被静默签收**：块边界截断（含只缺最后 7 字节尾）时 `decompress()` 可能不报错、")
    out.append("   也能返回全部正文，但 `eof=False`，运输层 EOF 后必须判为 `incomplete_open`；")
    out.append("   负载损坏/校验和错误/坏魔数抛出 `ZstdError`，判为 `rejected_error`。")
    out.append("   一次性 `decompress()` 或 `read()` 在部分截断空帧/开放帧上可能返回前缀甚至空结果，")
    out.append("   因此签收契约以流式 `eof` 为准，不能用“没抛异常”代替完成态。")
    out.append("4. **空输入的两种表现**：`compressobj()` 直接 finish 产出 13 字节带校验和空帧")
    out.append("   （`eof=True`，明文长度 0，可合法签收）；空输入只做 block flush 产出 **0 字节**，")
    out.append("   进程消失后消费端看到零字节流且 `eof=False`，属于“无对象”，不得签收为空对象。")
    out.append("")
    out.append("## 性能与资源门槛")
    out.append("")
    out.append("| 门槛 | 后端 | 实测 | 限制 | 结果 |")
    out.append("| --- | --- | --- | --- | --- |")
    rss = report["gates"]["rss_16m_12mib"]
    if rss.get("skipped"):
        out.append(f"| 16 MiB 额外 RSS | 全部 | 未在 smoke 运行（`full` 或 `rss-check` 测量） | < 12 MiB | ⏭️ |")
    else:
        for backend, info in rss["backends"].items():
            out.append(
                f"| 16 MiB 健康输入消费端额外峰值 RSS | `{backend}` | "
                f"{info['extra_consumer_rss_mib']} MiB（基线 {info['baseline_rss_mib']} / "
                f"峰值 {info['consumer_peak_rss_mib']} MiB）；线字节 {info['wire_bytes']}；"
                f"sha256 一致={info['sha256_match']} | < 12 MiB | "
                f"{'✅' if info['pass'] else '❌'} |"
            )
    phrase = report["gates"]["phrase_corpus_10s"]
    for backend, info in phrase["backends"].items():
        out.append(
            f"| 短语料本地一趟（双进程，{info['source_bytes']}B 明文 → {info['wire_bytes']}B 线） | "
            f"`{backend}` | {info['wall_seconds']}s，flush {info['flush_count']} 次，"
            f"sha 一致={info['sha256_match']} | < 10s | {'✅' if info['pass'] else '❌'} |"
        )
    out.append("")
    out.append("RSS 方法：每个后端先跑全新 `rss-baseline` 子进程（导入后端、构造上下文并预热），")
    out.append("再跑真实双进程 16 MiB 流式管线，消费端以 `getrusage(RUSAGE_SELF).ru_maxrss`（macOS 为字节）")
    out.append("报告峰值；额外 RSS = 消费端峰值 − 同后端基线峰值。管道按 64 KiB 读取、")
    out.append("再按 8 KiB 切片喂入解压对象以限制单次输出展开，输出分块落盘并增量 SHA-256，")
    out.append("内存不随 16 MiB 输入增长。")
    out.append("")
    out.append("## 双后端字节数与状态比对")
    out.append("")
    out.append("| 场景 | cext 线字节 | cffi 线字节 | 字节完全一致 | 边界状态一致 | 终判一致 |")
    out.append("| --- | --- | --- | --- | --- | --- |")
    for row in report["backend_comparison"]["scenarios"]:
        out.append(
            f"| `{row['scenario']}` | {row['wire_bytes']['cext']} | {row['wire_bytes']['cffi']} | "
            f"{'✅' if row['wire_byte_identical'] else '❌'} | "
            f"{'✅' if row['state_match'] else '❌'} | "
            f"{'✅' if row['decoded_sha_match'] else '❌'} |"
        )
    out.append("")
    out.append(f"对抗样本分类跨后端一致: {'✅' if report['backend_comparison']['adversarial_parity'] else '❌'}")
    out.append("")
    out.append("## 双进程场景边界观测（cext / cffi 同构）")
    out.append("")
    out.append("| 场景 | 后端 | 步 | 动作 | 线偏移 | 期望明文 | 实读明文 | eof | 判定 |")
    out.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for scenario in report["scenarios"]:
        for run in scenario["runs"]:
            for boundary in run["boundaries"]:
                obs = boundary["obs"]
                out.append(
                    f"| `{scenario['scenario']}` | `{run['backend']}` | {boundary['step']} | "
                    f"{boundary['op']} | {boundary['wire_offset']} | {boundary['expected_plaintext']} | "
                    f"{obs.get('output_bytes')} | {obs.get('eof')} | `{obs.get('verdict')}` |"
                )
    out.append("")
    out.append("## 对抗字节流矩阵")
    out.append("")
    out.append("| 后端 | 样本 | 读块 | 字节 | 判定 | 期望 | 错误 | 结果 |")
    out.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for backend, records in report["adversarial"].items():
        for record in records:
            expect = record.get("expect", "")
            ok = (record["verdict"] == expect) if expect in (VERDICT_SIGNED, VERDICT_INCOMPLETE, VERDICT_ERROR) else (record["verdict"] != VERDICT_SIGNED)
            out.append(
                f"| `{backend}` | `{record['id']}` | {record['chunk_size']} | {record['bytes']} | "
                f"`{record['verdict']}` | `{expect}` | {record.get('error_type') or ''} | "
                f"{'✅' if ok else '❌'} |"
            )
    out.append("")
    fanout = report["gates"].get("multi_client_fanout", {})
    if fanout:
        out.append("## 多客户端扇出与“flush 即完成”反例")
        out.append("")
        out.append("同一对象字节由 **3 个独立消费进程**（读块 1 / 4096 / 65536）各自签收，"
                   "结果必须一致：")
        out.append("")
        out.append("| 后端 | 工件 | 期望 | 三客户端判定 | 明文字节一致 |")
        out.append("| --- | --- | --- | --- | --- |")
        for item in fanout.get("clients", []):
            verdicts = sorted({c["verdict"] for c in item["clients"]})
            out.append(
                f"| `{item['backend']}` | `{item['artifact']}` | `{item['expected_verdict']}` | "
                f"{', '.join(f'{c['client']}=`{c['verdict']}`' for c in item['clients'])} | "
                f"{'✅' if item['identical_content'] else '❌'} |"
            )
        out.append("")
        out.append("朴素策略“第一次 flush 就签收”的反例（取自真实锁步观测，非事后假设）：")
        out.append("")
        out.append("| 场景 | 后端 | 朴素签收步 | 线偏移 | 朴素交付明文 | 完整对象明文 | 危害成立 |")
        out.append("| --- | --- | --- | --- | --- | --- | --- |")
        for naive in fanout.get("naive_contrast", []):
            out.append(
                f"| `{naive['scenario']}` | `{naive['backend']}` | step {naive['signed_at_step']} | "
                f"{naive['wire_offset']} | {naive['delivered_bytes']}B | "
                f"{naive['full_bytes']}B | "
                f"{'❌ 错误签收前缀' if naive['hazard_demonstrated'] else '—'} |"
            )
        out.append("")
        out.append("> 上表证明：按 flush 签收的客户端只会拿到第一个块边界之前的前缀；"
                   "本验收的诚实客户端一律等到 frame-end `eof=True` 才签收。")
        out.append("")
    out.append("## 复跑方式")
    out.append("")
    out.append("```bash")
    out.append("# 首次（若 .venv 未安装本库与两套后端）")
    out.append("bash .feedback/install.sh")
    out.append("")
    out.append("# 完整双进程验收（功能矩阵 + 对抗矩阵 + 双后端比对 + 短语计时 + 16MiB RSS）")
    out.append("./verify/run.sh full")
    out.append("")
    out.append("# 快速功能/对抗/比对/短语门槛（不含 16MiB RSS）")
    out.append("./verify/run.sh smoke")
    out.append("")
    out.append("# 仅 16MiB RSS 门槛")
    out.append(".venv/bin/python verify/zstd_flush_acceptance.py rss-check")
    out.append("")
    out.append("# 回归测试（可用 PYTHON_ZSTANDARD_IMPORT_POLICY=cffi 再跑一遍）")
    out.append(".venv/bin/python -m pytest tests/test_flush_acceptance.py -v")
    out.append("```")
    out.append("")
    out.append("原始工件（每条线字节、捕获 `.zst`、角色日志、JSON 结果）位于 "
                "`verify/acceptance-artifacts/`；机器可读报告为 `verify/acceptance-report.json`。")
    out.append("")
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list and args_list[0] in ROLES:
        return run_role(args_list[0], args_list[1:])
    if args_list and args_list[0] == "rss-check":
        return cmd_rss_check(args_list[1:])

    parser = argparse.ArgumentParser(
        description="SS-261208-B19 zstd flush/frame-end two-process acceptance")
    parser.add_argument("scale", nargs="?", choices=("smoke", "full"), default="full",
                        help="smoke: functional/adversarial/parity/phrase; full: also RSS gate")
    parser.add_argument("--workdir", default=str(VERIFY_DIR / "acceptance-artifacts"))
    parser.add_argument("--report", default=str(VERIFY_DIR / "acceptance-report.json"))
    parser.add_argument("--markdown", default=str(VERIFY_DIR / "ACCEPTANCE_REPORT.md"))
    parsed = parser.parse_args(args_list)

    workdir = Path(parsed.workdir)
    report = run_acceptance(parsed.scale, workdir)
    report_path = Path(parsed.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    if parsed.markdown:
        markdown_path = Path(parsed.markdown)
        markdown_path.parent.mkdir(parents=True, exist_ok=True)
        markdown_path.write_text(render_markdown(report), encoding="utf-8")
    print(console_summary(report))
    print(f"\nreport: {report_path}")
    if parsed.markdown:
        print(f"markdown: {parsed.markdown}")
    return 0 if report["summary"]["all_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
