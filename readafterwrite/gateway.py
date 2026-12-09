"""The interface layer that keeps confirmed writes visible across cutovers.

:class:`ReadAfterWriteGateway` fronts two independent stores (old and new).
It enforces the per-number version gate from :mod:`readafterwrite.core` and
provides:

* ``confirm``  - healthy write on the current authority, receipt returned;
* ``query``    - non-blocking read against the routed side -> READY/WAITING;
* ``inspect``  - honest per-side visibility for the same number;
* ``wait_ready`` - bounded polling for an explicit WAITING result;
* ``cutover``  - routing generation switch + pool generation invalidation;
* ``replicate_once`` / ``replicate_forever`` - version-gated catch-up copy.

Nothing here blocks unrelated reads: every query is a single indexed lookup
and a gate decision; catch-up runs as a separate background loop.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from dataclasses import dataclass
from typing import Any, Optional, Union

from .core import (
    CutoverState,
    GateDecision,
    GateStatus,
    Receipt,
    ReceiptLedger,
    Side,
    SideView,
    decide_gate,
)
from .store import MemorySideStore, SideStore, view_from_row

logger = logging.getLogger("readafterwrite")

Store = Union[SideStore, MemorySideStore]


@dataclass
class CustomerRead:
    """Result of the customer-facing ``get by confirmation number`` call."""

    number: str
    delivered: bool
    status: GateStatus
    served_side: Optional[Side]
    routed: GateDecision
    origin_fallback: Optional[GateDecision] = None
    both: Optional[dict[Side, SideView]] = None

    def summary(self) -> dict[str, Any]:
        return {
            "number": self.number,
            "delivered": self.delivered,
            "status": self.status.value,
            "served_side": self.served_side.value if self.served_side else None,
            "routed_target": self.routed.target.value,
            "routed_reason": self.routed.reason.value,
            "required_version": self.routed.required_version,
            "observed_version": self.routed.observed_version,
            "origin_fallback": (
                self.origin_fallback.public_dict()
                if self.origin_fallback is not None
                else None
            ),
        }


class ReadAfterWriteGateway:
    def __init__(
        self,
        old: Store,
        new: Store,
        *,
        ledger: Optional[ReceiptLedger] = None,
    ) -> None:
        self.stores: dict[Side, Store] = {Side.OLD: old, Side.NEW: new}
        self.state = CutoverState()
        self.ledger = ledger or ReceiptLedger()
        self._replication_tasks: dict[str, asyncio.Task] = {}
        self._copy_cursor: dict[str, int] = {}
        self._switch_lock = asyncio.Lock()

    # ------------------------------------------------------------------ setup
    @classmethod
    async def create(
        cls,
        old_dsn: str,
        new_dsn: str,
        *,
        old_kwargs: Optional[dict[str, Any]] = None,
        new_kwargs: Optional[dict[str, Any]] = None,
    ) -> "ReadAfterWriteGateway":
        old = await SideStore(Side.OLD, old_dsn, **(old_kwargs or {})).connect()
        new = await SideStore(Side.NEW, new_dsn, **(new_kwargs or {})).connect()
        gateway = cls(old, new)
        await gateway.install_schema()
        return gateway

    @classmethod
    def memory(cls) -> "ReadAfterWriteGateway":
        return cls(MemorySideStore(Side.OLD), MemorySideStore(Side.NEW))

    async def install_schema(self) -> None:
        for store in self.stores.values():
            await store.install_schema()

    async def aclose(self) -> None:
        await self.stop_replication()
        for store in self.stores.values():
            await store.close()

    def store(self, side: Side) -> Store:
        return self.stores[side]

    # --------------------------------------------------------------- writes
    async def confirm(
        self,
        number: str,
        payload: Optional[str] = None,
        *,
        side: Optional[Side] = None,
        version: Optional[int] = None,
    ) -> Receipt:
        """Commit a confirmed write on the authoritative side.

        The receipt is the customer's success number companion.  Versions are
        per-number monotonic: callers that replay/update a number pass an
        explicit increasing ``version``; fresh numbers default to version 1
        (or one above the highest generation the ledger knows).
        """

        target_side = side or self.state.write_side
        if version is None:
            prior = self.ledger.get(number)
            version = (prior.version + 1) if prior is not None else 1
        payload_text = payload if payload is not None else f"{number}@v{version}"
        row = await self.stores[target_side].record_version(
            number, version, target_side, payload_text
        )
        receipt = Receipt(
            number=number,
            version=version,
            origin=target_side,
            xid=row.get("txid"),
            seq=row.get("seq"),
            payload=payload_text,
        )
        self.ledger.remember(receipt)
        await self.stores[target_side].bump_progress(versions=1)
        return receipt

    async def confirm_version(
        self,
        number: str,
        version: int,
        payload: str,
        *,
        side: Side,
    ) -> Receipt:
        return await self.confirm(
            number, payload, side=side, version=version
        )

    # ---------------------------------------------------------------- reads
    def required_version_for(self, number: str) -> Optional[int]:
        receipt = self.ledger.get(number)
        return receipt.version if receipt is not None else None

    async def query(
        self,
        number: str,
        *,
        target: Optional[Side] = None,
        required_version: Optional[int] = None,
    ) -> GateDecision:
        """Non-blocking visibility gate for one number on one routed side."""

        read_side = target or self.state.read_side
        required = required_version or self.required_version_for(number)
        if required is None:
            # No receipt in this process: discover the newest committed
            # generation of the number across both timelines.  Per-number
            # versions are assigned by the write protocol, so the max is a
            # valid required watermark without comparing global positions.
            views = await self.inspect(number)
            candidates = [
                view.version
                for view in views.values()
                if view.present and view.version is not None
            ]
            if not candidates:
                view = views[read_side]
                return decide_gate(
                    number=number,
                    target=read_side,
                    required_version=0,
                    view=view,
                )
            required = max(candidates)
        row = await self.stores[read_side].latest(number)
        view = view_from_row(read_side, row)
        return decide_gate(
            number=number,
            target=read_side,
            required_version=required,
            view=view,
            row=row,
        )

    async def inspect(self, number: str) -> dict[Side, SideView]:
        """Return the truthful per-side state of the same confirmation number."""

        views: dict[Side, SideView] = {}
        for side, store in self.stores.items():
            views[side] = await store.observe(number)
        return views

    async def customer_read(
        self,
        number: str,
        *,
        allow_origin_fallback: bool = True,
    ) -> CustomerRead:
        """Customer-facing read by confirmation number.

        The routed side is always evaluated strictly first.  When it reports
        WAITING and fallback is allowed, the receipt origin (or whichever side
        already holds the required generation) is consulted; a delivery via
        fallback is labelled with its true serving side and keeps the routed
        side's WAITING decision visible instead of pretending it caught up.
        """

        routed = await self.query(number)
        both = await self.inspect(number)
        if routed.is_ready:
            return CustomerRead(
                number=number,
                delivered=True,
                status=GateStatus.READY,
                served_side=routed.target,
                routed=routed,
                both=both,
            )

        fallback_decision: Optional[GateDecision] = None
        served_side: Optional[Side] = None
        if allow_origin_fallback:
            receipt = self.ledger.get(number)
            candidate_sides: list[Side] = []
            if receipt is not None:
                candidate_sides.append(receipt.origin)
            for side in (Side.OLD, Side.NEW):
                if side not in candidate_sides:
                    candidate_sides.append(side)
            required = routed.required_version
            for candidate in candidate_sides:
                if candidate is routed.target:
                    continue
                decision = await self.query(
                    number, target=candidate, required_version=required
                )
                if decision.is_ready:
                    fallback_decision = decision
                    served_side = candidate
                    break
                if fallback_decision is None:
                    fallback_decision = decision

        if fallback_decision is not None and fallback_decision.is_ready:
            return CustomerRead(
                number=number,
                delivered=True,
                status=GateStatus.READY,
                served_side=served_side,
                routed=routed,
                origin_fallback=fallback_decision,
                both=both,
            )

        return CustomerRead(
            number=number,
            delivered=False,
            status=GateStatus.WAITING,
            served_side=None,
            routed=routed,
            origin_fallback=fallback_decision,
            both=both,
        )

    async def wait_ready(
        self,
        number: str,
        *,
        timeout: float = 15.0,
        interval: float = 0.02,
        target: Optional[Side] = None,
        required_version: Optional[int] = None,
    ) -> GateDecision:
        """Poll a WAITING number until the target satisfies the receipt."""

        deadline = asyncio.get_running_loop().time() + timeout
        decision = await self.query(
            number, target=target, required_version=required_version
        )
        while not decision.is_ready:
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                return decision
            await asyncio.sleep(min(interval, remaining))
            decision = await self.query(
                number, target=target, required_version=required_version
            )
        return decision

    # ------------------------------------------------------------- cutovers
    async def cutover(
        self,
        target: Side,
        *,
        note: str = "cutover",
        expire_pools: bool = True,
        copy_once: bool = False,
        copy_source: Optional[Side] = None,
    ) -> int:
        """Switch write+read routing to ``target``.

        Pool generations are invalidated on both sides so asyncpg replaces
        pooled connections on next acquire (the pool-identity boundary of a
        cutover).  Optionally run one version-gated catch-up copy from the
        previous authority.
        """

        async with self._switch_lock:
            generation = self.state.switch(target, note=note)
            logger.info("cutover generation=%s target=%s note=%s",
                        generation, target.value, note)
            if expire_pools:
                for store in self.stores.values():
                    await store.expire_connections()
            if copy_once:
                source_side = copy_source or target.other
                await self.replicate_once(source_side, target)
            return generation

    async def replicate_once(
        self,
        source: Side,
        target: Side,
        *,
        batch: int = 500,
        max_batches: int = 64,
        reset_cursor: bool = False,
    ) -> int:
        """Copy new source rows to target using a local ``seq`` cursor.

        The cursor orders one source timeline only; satisfaction is still
        decided per ``(number, version)`` by the gate.  Inserts are idempotent
        (``ON CONFLICT DO NOTHING``), so overlapping bidirectional loops and
        repeated cutovers are safe.
        """

        key = f"{source.value}>{target.value}"
        cursor = 0 if reset_cursor else self._copy_cursor.get(key, 0)
        total = 0
        for _ in range(max_batches):
            rows = await self.stores[source].fetch_after_seq(cursor, limit=batch)
            if not rows:
                break
            await self.stores[target].insert_copied(rows)
            total += len(rows)
            cursor = max(int(row["seq"]) for row in rows)
            self._copy_cursor[key] = cursor
            if len(rows) < batch:
                break
        return total

    async def replicate_forever(
        self,
        source: Side,
        target: Side,
        *,
        interval: float = 0.02,
        stop: Optional[asyncio.Event] = None,
        name: Optional[str] = None,
    ) -> asyncio.Task:
        """Start a background incremental catch-up loop."""

        stop_event = stop or asyncio.Event()

        async def _loop() -> None:
            while not stop_event.is_set():
                try:
                    await self.replicate_once(source, target)
                except Exception:  # noqa: BLE001 - keep the loop alive
                    logger.exception("replication pass %s->%s failed",
                                     source.value, target.value)
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=interval)
                except asyncio.TimeoutError:
                    pass

        task = asyncio.create_task(_loop(), name=name or f"replicate-{source}-{target}")
        key = f"{source.value}->{target.value}"
        self._replication_tasks[key] = task
        return task

    async def stop_replication(self) -> None:
        for task in self._replication_tasks.values():
            task.cancel()
        for task in self._replication_tasks.values():
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        self._replication_tasks.clear()
