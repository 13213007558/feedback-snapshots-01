"""Rule-generation pinned WebSocket sessions for Falcon ASGI.

This package is the self-contained fix for the two-entry WebSocket incident
where withdrawing the trial processing rule reinterpreted a long-lived
console connection with the production convention. Core building blocks are
imported eagerly; the Uvicorn-backed runner and acceptance scenario are
exposed lazily so that ``python -m rule_generation.server`` (and the other
module entry points) execute without a duplicate-import warning.

Public API:

* :class:`~rule_generation.generations.RuleGeneration` /
  :class:`~rule_generation.generations.RuleRegistry` - immutable rule
  generations pinned per connection at handshake;
* :class:`~rule_generation.hub.Session` / :class:`~rule_generation.hub.Hub` -
  per-session FIFO send sequencing, byte-bounded backlog and fan-out;
* :class:`~rule_generation.trace.TraceRecorder` /
  :func:`~rule_generation.trace.validate_trace` - consistent handshake,
  sequence and exit attribution;
* :class:`~rule_generation.service.RuleSwitchService` - builds the Falcon
  ASGI application with ``/status``, ``/status/page``, ``/admin/rules``,
  ``/ws/producer`` and ``/ws/console``;
* :func:`~rule_generation.server.start_server` and
  :func:`~rule_generation.acceptance.run_acceptance` - live runner and the
  full 32-session acceptance scenario (lazy attributes).
"""

from __future__ import annotations

from typing import Any

from .backlog import BufferBudget
from .backlog import DEFAULT_BACKLOG_LIMIT
from .generations import RuleGeneration
from .generations import RuleRegistry
from .generations import STANDARD_RULE
from .generations import TRIAL_RULE
from .hub import Hub
from .hub import Session
from .service import RuleSwitchService
from .trace import TraceRecorder
from .trace import validate_trace

__all__ = [
    'BufferBudget',
    'DEFAULT_BACKLOG_LIMIT',
    'Hub',
    'RuleGeneration',
    'RuleRegistry',
    'RuleSwitchService',
    'STANDARD_RULE',
    'Session',
    'TRIAL_RULE',
    'TraceRecorder',
    'run_acceptance',
    'start_server',
    'validate_trace',
]

__version__ = '1.0.0'

_LAZY_EXPORTS = {
    'run_acceptance': ('rule_generation.acceptance', 'run_acceptance'),
    'start_server': ('rule_generation.server', 'start_server'),
}


def __getattr__(name: str) -> Any:
    """Load the Uvicorn/acceptance entry points only when requested."""
    if name in _LAZY_EXPORTS:
        module_name, attribute = _LAZY_EXPORTS[name]
        module = __import__(module_name, fromlist=[attribute])
        value = getattr(module, attribute)
        globals()[name] = value
        return value
    raise AttributeError(f'module {__name__!r} has no attribute {name!r}')
