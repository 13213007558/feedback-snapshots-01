"""Topology provisioning and mirror lag measurement for the two domains."""

from __future__ import annotations

import asyncio
import datetime as dt
from dataclasses import asdict, dataclass
from typing import Any, Dict, Optional

import nats.js.errors as js_errors
from nats.js import api

from .broker import Broker
from .config import RunConfig, RunPaths
from .model import (
    EVENT_ID_HEADER,
    OUTCOME_ACKED,
    AttemptRecord,
    BusinessEvent,
    append_jsonl,
    atomic_write_json,
    now_ms,
)
from .util import get_logger

log = get_logger("topology")


def memory_stream_config(name: str, subjects: list[str], duplicate_window_s: float = 600.0) -> api.StreamConfig:
    return api.StreamConfig(
        name=name,
        subjects=subjects,
        storage=api.StorageType.MEMORY,
        retention=api.RetentionPolicy.LIMITS,
        discard=api.DiscardPolicy.OLD,
        max_msgs=-1,
        duplicate_window=duplicate_window_s,
    )


def mirror_config(cfg: RunConfig) -> api.StreamConfig:
    return api.StreamConfig(
        name=cfg.mirror_stream,
        mirror=api.StreamSource(
            name=cfg.old_stream,
            external=api.ExternalStream(api=f"$JS.{cfg.old.domain}.API"),
        ),
        storage=api.StorageType.MEMORY,
        duplicate_window=600.0,
    )


async def ensure_stream(js, config: api.StreamConfig) -> api.StreamInfo:
    try:
        return await js.add_stream(config=config)
    except js_errors.APIError as exc:
        message = str(exc).lower()
        if "already" in message or "name exist" in message or "10058" in message or "10059" in message:
            log.info("stream %s already exists, reusing", config.name)
            return await js.stream_info(config.name)
        raise


async def publish_event(js, subject: str, event: BusinessEvent, timeout: float = 5.0):
    """Publish one business event with its idempotency header; returns PubAck."""
    return await js.publish(
        subject,
        event.body(),
        timeout=timeout,
        headers=event.headers(msg_id_dedup=True),
    )


@dataclass(slots=True)
class LagSample:
    ts_ms: int
    lag_ms: float
    seq_lag: Optional[int]
    old_last_seq: Optional[int]
    mirror_last_seq: Optional[int]
    old_tail_time: Optional[str]
    mirror_tail_time: Optional[str]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _to_ms(value: Optional[dt.datetime]) -> Optional[int]:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=dt.timezone.utc)
    return int(value.timestamp() * 1000)


async def measure_lag(old_broker: Broker, new_broker: Broker, cfg: RunConfig) -> LagSample:
    """Measure replication time lag between the old source tail and its mirror.

    Mirrored messages preserve the source server's timestamp, so the gap
    between the two tail timestamps is the event-time replication delay.
    """
    js_old = old_broker.js()
    js_new = new_broker.js()
    old_info = await js_old.stream_info(cfg.old_stream)
    mirror_info = await js_new.stream_info(cfg.mirror_stream)

    old_tail_ms = None
    mirror_tail_ms = None
    old_tail_iso = None
    mirror_tail_iso = None
    if old_info.state.last_seq and old_info.state.last_seq > 0:
        old_msg = await js_old.get_msg(cfg.old_stream, seq=old_info.state.last_seq)
        old_tail_ms = _to_ms(old_msg.time)
        old_tail_iso = old_msg.time.isoformat() if old_msg.time else None
    if mirror_info.state.last_seq and mirror_info.state.last_seq > 0:
        mirror_msg = await js_new.get_msg(cfg.mirror_stream, seq=mirror_info.state.last_seq)
        mirror_tail_ms = _to_ms(mirror_msg.time)
        mirror_tail_iso = mirror_msg.time.isoformat() if mirror_msg.time else None

    lag_ms = 0.0
    if old_tail_ms is not None and mirror_tail_ms is not None:
        lag_ms = float(old_tail_ms - mirror_tail_ms)
        if lag_ms < 0:
            lag_ms = 0.0
    seq_lag = mirror_info.mirror.lag if mirror_info.mirror is not None else None
    return LagSample(
        ts_ms=now_ms(),
        lag_ms=round(lag_ms, 1),
        seq_lag=seq_lag,
        old_last_seq=old_info.state.last_seq,
        mirror_last_seq=mirror_info.state.last_seq,
        old_tail_time=old_tail_iso,
        mirror_tail_time=mirror_tail_iso,
    )


async def wait_mirror_catchup(
    new_broker: Broker, cfg: RunConfig, min_messages: int, timeout_s: float = 30.0
) -> api.StreamInfo:
    js_new = new_broker.js()
    deadline = asyncio.get_running_loop().time() + timeout_s
    last_error: Optional[str] = None
    while asyncio.get_running_loop().time() < deadline:
        try:
            info = await js_new.stream_info(cfg.mirror_stream)
            if info.mirror is not None and info.mirror.error:
                last_error = str(info.mirror.error)
            if info.state.messages >= min_messages and (info.mirror is None or not info.mirror.error):
                return info
        except Exception as exc:  # mirror may still be establishing
            last_error = f"{type(exc).__name__}: {exc}"
        await asyncio.sleep(0.2)
    raise TimeoutError(f"mirror {cfg.mirror_stream} did not reach {min_messages} messages: {last_error}")


async def provision_topology(cfg: RunConfig, paths: RunPaths, old_broker: Broker, new_broker: Broker) -> Dict[str, Any]:
    """Create the old authoritative stream, the cross-domain mirror and the
    new authoritative writable stream, then seed the historical events."""
    paths.ensure()
    js_old = old_broker.js()
    js_new = new_broker.js()

    await ensure_stream(js_old, memory_stream_config(cfg.old_stream, [cfg.old_subject]))
    log.info("old authoritative stream ready: %s subject=%s domain=%s", cfg.old_stream, cfg.old_subject, cfg.old.domain)

    seed_ids: list[str] = []
    seed_journal = paths.ack_journal("seed")
    for index in range(1, cfg.seed_count + 1):
        event = BusinessEvent.new(cfg.experiment, "seed", index, kind="report", batch="history")
        seed_ids.append(event.event_id)
        try:
            ack = await publish_event(js_old, cfg.old_subject, event, timeout=5.0)
            append_jsonl(
                seed_journal,
                AttemptRecord(
                    event_id=event.event_id,
                    writer_id="seed",
                    attempt=1,
                    target_side=cfg.old.side,
                    stream=cfg.old_stream,
                    subject=cfg.old_subject,
                    outcome=OUTCOME_ACKED,
                    seq=ack.seq,
                    ack_domain=getattr(ack, "domain", None),
                    duplicate=ack.duplicate,
                ),
            )
        except Exception as exc:
            append_jsonl(
                seed_journal,
                AttemptRecord(
                    event_id=event.event_id,
                    writer_id="seed",
                    attempt=1,
                    target_side=cfg.old.side,
                    stream=cfg.old_stream,
                    subject=cfg.old_subject,
                    outcome="failed",
                    error=f"{type(exc).__name__}: {exc}",
                ),
            )
            raise

    await ensure_stream(js_new, mirror_config(cfg))
    log.info(
        "cross-domain mirror ready: %s -> %s via $JS.%s.API over leaf",
        cfg.mirror_stream,
        cfg.old_stream,
        cfg.old.domain,
    )
    mirror_info = await wait_mirror_catchup(new_broker, cfg, cfg.seed_count)
    log.info(
        "mirror caught up seed: messages=%s last_seq=%s lag=%s",
        mirror_info.state.messages,
        mirror_info.state.last_seq,
        mirror_info.mirror.lag if mirror_info.mirror else None,
    )

    await ensure_stream(js_new, memory_stream_config(cfg.new_stream, [cfg.new_subject]))
    log.info(
        "new authoritative writable stream ready: %s subject=%s domain=%s",
        cfg.new_stream,
        cfg.new_subject,
        cfg.new.domain,
    )

    topology = {
        "experiment": cfg.experiment,
        "created_ms": now_ms(),
        "old": {
            "host": cfg.old.host,
            "port": cfg.old.port,
            "domain": cfg.old.domain,
            "stream": cfg.old_stream,
            "subject": cfg.old_subject,
        },
        "new": {
            "host": cfg.new.host,
            "port": cfg.new.port,
            "domain": cfg.new.domain,
            "mirror_stream": cfg.mirror_stream,
            "new_stream": cfg.new_stream,
            "new_subject": cfg.new_subject,
            "external_api": f"$JS.{cfg.old.domain}.API",
        },
        "seed_count": cfg.seed_count,
        "seed_event_ids": seed_ids,
        "mirror_initial": {"messages": mirror_info.state.messages, "last_seq": mirror_info.state.last_seq},
        "event_id_header": EVENT_ID_HEADER,
    }
    atomic_write_json(paths.topology_json, topology)
    log.info("topology streams ready (barrier is released by the controller after the chaos plan)")
    return topology


def json_dumps(value: Any) -> str:
    import json

    return json.dumps(value, ensure_ascii=False)
