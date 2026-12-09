"""T27: two-Redis cutover lease-reconciliation drill for Kombu.

The package drives a real cutover between two independent Redis instances
(``LAB_OLD_HOST`` / ``LAB_NEW_HOST`` as provisioned by ``.feedback/lab.py``),
runs parallel producers and consumers on both sides, injects a broker stall,
exercises visibility-timeout restore and shutdown restore, and reconciles the
business job table so that completed business numbers take effect exactly once
while genuine failures are retried.
"""
