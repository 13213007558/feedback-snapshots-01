"""Authoritative group membership manifest.

The manifest is the source of truth for "each group's real members".  The
migration reconciler never sums per-backend chord counters: it walks these
member ids and reads the real terminal result key on both Redis generations.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field

OK_GROUP_SUFFIX = "ok"
FAIL_GROUP_SUFFIX = "fail"

OK_MEMBER_COUNT = 160
FAIL_MEMBER_COUNT = 96
TOTAL_MEMBER_COUNT = OK_MEMBER_COUNT + FAIL_MEMBER_COUNT  # 256

CUTOVER_AFTER_OLD_ROUTES = 32
RETRY_DELAY_SECONDS = 0.7
POLL_INTERVAL_SECONDS = 0.02
ALIGN_INTERVAL_SECONDS = 0.20


@dataclass(frozen=True)
class Member:
    tid: str
    index: int
    value: int
    work_ms: int = 20
    fail: bool = False
    marker: str | None = None
    route_pin: str | None = None  # drill pin: force first write to 'old'/'new'


@dataclass(frozen=True)
class GroupPlan:
    gid: str
    suffix: str
    kind: str  # "ok" | "error"
    members: tuple[Member, ...]
    expected_total: int | None = None
    bad_tid: str | None = None

    def member(self, tid: str) -> Member:
        for member in self.members:
            if member.tid == tid:
                return member
        raise KeyError(tid)

    def to_dict(self) -> dict:
        return {
            "gid": self.gid,
            "suffix": self.suffix,
            "kind": self.kind,
            "expected_total": self.expected_total,
            "bad_tid": self.bad_tid,
            "members": [asdict(m) for m in self.members],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "GroupPlan":
        return cls(
            gid=data["gid"],
            suffix=data["suffix"],
            kind=data["kind"],
            expected_total=data.get("expected_total"),
            bad_tid=data.get("bad_tid"),
            members=tuple(Member(**m) for m in data["members"]),
        )


@dataclass(frozen=True)
class Plan:
    run_id: str
    ok: GroupPlan
    fail: GroupPlan

    @property
    def groups(self) -> tuple[GroupPlan, ...]:
        return (self.ok, self.fail)

    @property
    def all_members(self) -> tuple[Member, ...]:
        return self.ok.members + self.fail.members

    def group(self, gid: str) -> GroupPlan:
        for group in self.groups:
            if group.gid == gid:
                return group
        raise KeyError(gid)

    def to_json(self) -> str:
        return json.dumps(
            {"run_id": self.run_id, "ok": self.ok.to_dict(),
             "fail": self.fail.to_dict()},
            ensure_ascii=False, sort_keys=True,
        )

    @classmethod
    def from_json(cls, raw: str | bytes | None) -> "Plan | None":
        if raw is None:
            return None
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        data = json.loads(raw)
        return cls(run_id=data["run_id"],
                   ok=GroupPlan.from_dict(data["ok"]),
                   fail=GroupPlan.from_dict(data["fail"]))


def build_plan(run_id: str,
               ok_count: int = OK_MEMBER_COUNT,
               fail_count: int = FAIL_MEMBER_COUNT,
               member_delay_ms: int = 20,
               victim_extra_delay_ms: int = 170,
               bad_index: int = 42) -> Plan:
    """Build the 256-member drill plan.

    * The success group has ``ok_count`` members returning their index; the
      last member is the drill victim: slower and pinned to the OLD
      generation so its terminal receipt exists on the old side when the
      injected reply loss + retry happen.
    * The failure group has ``fail_count`` members; member ``bad_index``
      raises a distinctive ValueError and is pinned to the NEW generation so
      the failure report lands in the same cutover window.
    """
    ok_gid = f"{OK_GROUP_SUFFIX}-{run_id}"
    fail_gid = f"{FAIL_GROUP_SUFFIX}-{run_id}"

    ok_members: list[Member] = []
    for index in range(ok_count):
        is_victim = index == ok_count - 1
        ok_members.append(Member(
            tid=f"mem-{run_id}-{OK_GROUP_SUFFIX}-{index:04d}",
            index=index,
            value=index,
            work_ms=member_delay_ms + (victim_extra_delay_ms if is_victim else 0),
            route_pin="old" if is_victim else None,
        ))
    ok_total = ok_count * (ok_count - 1) // 2

    bad_tid = f"mem-{run_id}-{FAIL_GROUP_SUFFIX}-{bad_index:04d}"
    fail_members: list[Member] = []
    for index in range(fail_count):
        is_bad = index == bad_index
        fail_members.append(Member(
            tid=f"mem-{run_id}-{FAIL_GROUP_SUFFIX}-{index:04d}",
            index=index,
            value=1000 + index,
            work_ms=member_delay_ms,
            fail=is_bad,
            marker=(f"MIGLAB_INJECTED_FAILURE member {bad_tid}: "
                    f"simulated subtask failure at index {bad_index}"),
            route_pin="new" if is_bad else None,
        ))

    return Plan(
        run_id=run_id,
        ok=GroupPlan(gid=ok_gid, suffix=OK_GROUP_SUFFIX, kind="ok",
                     members=tuple(ok_members), expected_total=ok_total),
        fail=GroupPlan(gid=fail_gid, suffix=FAIL_GROUP_SUFFIX, kind="error",
                       members=tuple(fail_members), bad_tid=bad_tid),
    )


def summary_task_id(gid: str) -> str:
    """Deterministic summary task id: republishing is idempotent at key level."""
    return f"summary-{gid}"
