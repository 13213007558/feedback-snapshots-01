"""Online JetStream domain migration with business-event reconciliation.

The package implements the cutover/rollback application for two independent
JetStream domains connected by a leafnode link.  Identity and reconciliation
use the business event number (``X-Event-Id``), never the per-stream sequence
number, because every domain/stream assigns its own sequence space and publish
acknowledgements are scoped to the stream that stored the message.

Entry points:

* ``python -m cutover.cli scenario`` -- self-contained end-to-end acceptance
  run (three writer coroutines + controller + reconciliation) in one process.
* ``python -m cutover.lab_entry`` -- role dispatch for the Linux lab's
  ``--peers N`` containers (peers 0..2 are the three writer containers, the
  last peer is the migration controller).
* ``python -m cutover.cli reconcile`` -- reconcile a live pair of brokers
  against the acknowledgement journals of a run directory.
"""

__version__ = "1.0.0"
