"""T09: exclusive-consumer handover with per-device ordering across two brokers.

The package is an exercise harness, not part of the pika library. It runs inside
the batch Linux lab (``.feedback/lab.py --peers 2``): peer 1 is the independent
pressure vessel, peer 0 runs the cutover service and the broker observer.
"""

__all__ = ['model', 'broker', 'pressure', 'service', 'experiment']
