"""Business cache-rule update entry point.

This is the single, clearly-named business action used by the scenario when
the cache rule change lands *only* in the public child template.  It is the
recorded **invalidation location** in the acceptance ledger: the in-memory
backend stores the ``file:line in function`` captured here together with the
selector and reason.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from email_fragment.keys import location_here
from email_fragment.service import (
    ChildRuleUpdate,
    EmailFragmentService,
    LateProducerTicket,
)


@dataclass
class RuleUpdateOutcome:
    update: ChildRuleUpdate
    invalidation: dict[str, Any]
    ticket: LateProducerTicket
    location: str


def apply_child_cache_rule_update(
    service: EmailFragmentService,
    site: str = "public",
    *,
    captured_step: str = "warmup:public#1",
) -> RuleUpdateOutcome:
    """Apply the child-only cache rule update and invalidate its fragment.

    The provider-versioned key changes automatically because the child
    template source changes; the explicit selector invalidation additionally
    removes the old generation entry, bumps the write fence, and records
    where the invalidation was requested.  The shared parent fragment and the
    other site's fragments are outside the selector and stay cached.
    """

    location = location_here()
    update = service.prepare_child_rule_update(site)
    reason = (
        f"缓存规则更新仅作用于子模板 {update.uri}："
        f"{update.const} {update.old_rule} -> {update.new_rule}；"
        f"按实际提供内容的模板 {update.uri} 对用途 {update.selector[0]} "
        f"的片段 {update.fragment} 做版本失效（父模板继承片段与另一站点不受影响）"
    )
    invalidation = service.invalidate_child_rule_fragment(
        update, reason=reason, location=location
    )
    ticket = service.build_old_producer_ticket(
        update, captured_step=captured_step
    )
    return RuleUpdateOutcome(
        update=update,
        invalidation=invalidation,
        ticket=ticket,
        location=location,
    )
