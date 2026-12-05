"""In-memory emitter for local verification and tests.

It behaves like :class:`aws_xray_sdk.core.emitters.udp_emitter.UDPEmitter`
at the recorder boundary: ``send_entity`` receives a Segment or
Subsegment, serializes it with the SDK convention and frames the payload
with the same ``{"format":"json","version":1}`` protocol header. Instead of
opening a UDP socket it records a :class:`Delivery` for every actual
delivery, in real send order.

When a :class:`~aws_xray_sdk.core.utils.disclosure.DisclosureRule` is
supplied, every captured document is the rule's projection, applied at this
single emitter exit. Because both the parent segment send and the early
streamed child send go through ``send_entity``, one rule instance governs
both deliveries. The source entity is retained on the delivery so callers
can read the complete original record back.
"""

import json
import logging
import threading
from collections import namedtuple

from .udp_emitter import PROTOCOL_DELIMITER, PROTOCOL_HEADER

log = logging.getLogger(__name__)

#: One actual emitter delivery.
#:
#: ``seq`` is the 1-based delivery order; ``entity`` is the original
#: Segment/Subsegment handed to the emitter; ``document`` is the exact
#: parsed JSON document delivered to the collector (disclosure-projected when
#: a rule is configured); ``payload`` is the JSON body; ``message`` is the
#: full framed wire message (protocol header + newline + payload).
Delivery = namedtuple(
    'Delivery',
    ['seq', 'entity', 'document', 'payload', 'message'],
)


class InMemoryEmitter:
    """Collect trace fragments in memory without any network IO."""

    def __init__(self, rule=None):
        """
        :param rule: optional :class:`DisclosureRule` applied to every
            delivered document at the emitter exit.
        """
        self._lock = threading.Lock()
        self._deliveries = []
        self.rule = rule
        self.daemon_address = None

    def send_entity(self, entity):
        """Serialize and record one entity, applying the disclosure rule."""
        source_document = entity.to_dict()
        if self.rule is not None:
            document = self.rule.project(source_document)
        else:
            document = source_document

        payload = json.dumps(document, default=str)
        message = '{header}{delimiter}{payload}'.format(
            header=PROTOCOL_HEADER,
            delimiter=PROTOCOL_DELIMITER,
            payload=payload,
        )

        with self._lock:
            delivery = Delivery(
                seq=len(self._deliveries) + 1,
                entity=entity,
                document=document,
                payload=payload,
                message=message,
            )
            self._deliveries.append(delivery)

        log.debug(
            'InMemoryEmitter captured delivery #%s (%s): %s',
            delivery.seq,
            document.get('name') if isinstance(document, dict) else None,
            payload,
        )
        return delivery

    @property
    def deliveries(self):
        """All deliveries in real send order."""
        with self._lock:
            return list(self._deliveries)

    @property
    def documents(self):
        """The delivered (possibly projected) documents in send order."""
        return [delivery.document for delivery in self.deliveries]

    @property
    def messages(self):
        """The full framed wire messages in send order."""
        return [delivery.message for delivery in self.deliveries]

    def reset(self):
        """Drop all captured deliveries."""
        with self._lock:
            self._deliveries.clear()

    def set_daemon_address(self, address):
        """Interface parity with ``UDPEmitter``; the sink has no socket."""
        self.daemon_address = address
