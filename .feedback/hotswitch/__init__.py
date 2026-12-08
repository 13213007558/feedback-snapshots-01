"""Live, in-process switching between the two supported RESP parser backends.

The package implements a *hot* cutover for a running redis-py service: the
pure-Python RESP parser (``_RESP2Parser`` / ``_RESP3Parser``) and the C
``hiredis`` parser (``_HiredisParser``) are exchanged on already-open
connections without closing a socket or restarting the process.

Public entry points:

* :class:`hotswitch.coordinator.ParserHotSwitch` -- coordinates a cutover across
  every connection of one or more connection pools, only at clean reply
  boundaries, and records per-connection evidence.
* :func:`hotswitch.coordinator.switch_parser_for` -- switch a single pool and
  block until every connection it owns has converged.
* :mod:`hotswitch.evidence` -- socket byte counters, RSS sampling, client
  receipts and the perf/dtrace command strings used to reconcile a cutover.

Everything here is additive operational tooling. It drives the library's own
public, already-supported ``Connection.set_parser`` / parser ``on_connect``
seam (the same primitive the RESP2/RESP3 handshake fallback uses on a live
socket) and never patches library internals.
"""

from .coordinator import (
    ParserHotSwitch,
    SwitchError,
    backend_for,
    switch_parser_for,
)

__all__ = [
    "ParserHotSwitch",
    "SwitchError",
    "backend_for",
    "switch_parser_for",
]
