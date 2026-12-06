"""Offline harness used by the garbage-collection concurrency tests.

These pieces run inside a spawned subprocess (a real, separate pre-commit
process) so that an in-flight hook and a garbage collection can overlap.  The
``fake`` language needs no network access: its "environment" is just a
directory containing a record of the additional dependencies it was built
with, and its hook blocks on a barrier file so a test can pause execution at a
known point.
"""
