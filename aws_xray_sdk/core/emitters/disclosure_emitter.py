"""Emitter wrapper that enforces one disclosure rule at the egress.

The wrapper sits in front of any emitter implementing the recorder emitter
contract (``send_entity``), notably the stock
:class:`aws_xray_sdk.core.emitters.udp_emitter.UDPEmitter` or an
:class:`~aws_xray_sdk.core.emitters.in_memory_emitter.InMemoryEmitter`.

Every Segment or Subsegment is projected through the same
:class:`~aws_xray_sdk.core.utils.disclosure.DisclosureRule` before it reaches
the wrapped transport. The recorder has two send exits -- the parent segment
send and the streamed early-child send -- and both call this single
``send_entity`` method, so the disclosure policy is identical for the two
deliveries. Projection creates a new document and never mutates the original
entity.
"""

import logging

from ..utils.disclosure import DisclosedEntity

log = logging.getLogger(__name__)


class DisclosureEmitter:
    """Apply a :class:`DisclosureRule` to every entity sent to ``inner``."""

    def __init__(self, inner, rule):
        """
        :param inner: the transport emitter that actually delivers bytes
            (for example a :class:`UDPEmitter`).
        :param rule: the single disclosure rule applied to all entities.
        """
        self.inner = inner
        self.rule = rule

    def send_entity(self, entity):
        """Project ``entity`` with the shared rule and forward the view."""
        document = self.rule.project_entity(entity)
        return self.inner.send_entity(DisclosedEntity(document))

    def __getattr__(self, name):
        # Proxy transport-level attributes/methods such as
        # ``set_daemon_address``, ``ip`` and ``port`` to the wrapped emitter.
        return getattr(self.inner, name)
