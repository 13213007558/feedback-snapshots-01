"""Immutable rule generations and the in-place generation registry.

A :class:`RuleGeneration` is an immutable snapshot of the processing rules
and wire convention in effect for a configuration era. Each WebSocket
session captures one generation at its handshake and keeps using that exact
object for every frame it encodes and decodes for its whole lifetime.

The registry is swapped atomically via :meth:`RuleRegistry.withdraw_trial`
(or :meth:`RuleRegistry.publish`). The swap never touches established
sessions: only handshakes that complete after the swap observe the new
current generation. This is the core fix for the incident where a long-lived
console connection was reinterpreted with the newer production convention
after the withdrawal point.
"""

from __future__ import annotations

from dataclasses import dataclass
import time
from typing import Any

from .protocol import dumps_frame
from .protocol import ENDPOINT_CONSOLE
from .protocol import ENDPOINT_PRODUCER
from .protocol import FRAME_HELLO
from .protocol import FRAME_PONG
from .protocol import FRAME_STATE
from .protocol import FRAME_TRIAL_PONG
from .protocol import FRAME_TRIAL_RETIRED
from .protocol import FRAME_TRIAL_STATE
from .protocol import loads_frame
from .protocol import PROTOCOL_STANDARD
from .protocol import PROTOCOL_TRIAL
from .protocol import ROLE_CONSOLE
from .protocol import ROLE_PRODUCER
from .protocol import STANDARD_RULE_ID
from .protocol import TRIAL_ID
from .protocol import trial_phase
from .protocol import TRIAL_RULE_ID


@dataclass(frozen=True)
class RuleSwitch:
    """Record of an atomic configuration generation swap."""

    old: int
    new: int
    old_rule: str
    new_rule: str
    changed: bool
    at: float

    def public(self) -> dict[str, Any]:
        """Return a JSON-serializable representation for the control API."""
        return {
            'old_generation': self.old,
            'new_generation': self.new,
            'old_rule': self.old_rule,
            'new_rule': self.new_rule,
            'changed': self.changed,
            'at': self.at,
        }


class RuleGeneration:
    """One immutable configuration era with its console wire convention."""

    __slots__ = (
        'generation',
        'rule_id',
        'console_protocol',
        'summary',
    )

    def __init__(
        self,
        generation: int,
        rule_id: str,
        console_protocol: str,
        summary: str,
    ) -> None:
        self.generation = generation
        self.rule_id = rule_id
        self.console_protocol = console_protocol
        self.summary = summary

    def protocol_for(self, role: str) -> str:
        """Return the wire convention a session of ``role`` must use.

        The production endpoint always speaks the stable standard
        convention; only the console convention changes with the rule
        generation (trial-v1 before withdrawal, standard-v2 afterwards).
        """
        if role == ROLE_PRODUCER:
            return PROTOCOL_STANDARD
        if role == ROLE_CONSOLE:
            return self.console_protocol
        raise ValueError(f'unknown WebSocket role: {role!r}')

    def endpoint_for(self, role: str) -> str:
        """Return the route path owned by ``role``."""
        if role == ROLE_PRODUCER:
            return ENDPOINT_PRODUCER
        if role == ROLE_CONSOLE:
            return ENDPOINT_CONSOLE
        raise ValueError(f'unknown WebSocket role: {role!r}')

    def public(self) -> dict[str, Any]:
        """Return a JSON-serializable description of this generation."""
        return {
            'generation': self.generation,
            'rule_id': self.rule_id,
            'console_protocol': self.console_protocol,
            'production_protocol': PROTOCOL_STANDARD,
            'summary': self.summary,
        }

    def encode_hello(
        self, *, role: str, session_id: str, seq: int, pid: int
    ) -> dict[str, Any]:
        """Build the first frame sent immediately after a successful handshake."""
        protocol = self.protocol_for(role)
        if protocol == PROTOCOL_TRIAL:
            return {
                'v': 1,
                'type': FRAME_HELLO,
                'protocol': PROTOCOL_TRIAL,
                'rule': self.rule_id,
                'role': role,
                'session': session_id,
                'n': seq,
                'pid': pid,
                'trial_id': TRIAL_ID,
            }
        return {
            'type': FRAME_HELLO,
            'protocol': PROTOCOL_STANDARD,
            'rule': self.rule_id,
            'role': role,
            'session': session_id,
            'seq': seq,
            'pid': pid,
        }

    def encode_state(
        self,
        *,
        role: str,
        session_id: str,
        seq: int,
        tick: int,
        canonical: dict[str, Any],
    ) -> dict[str, Any]:
        """Encode one canonical state tick using this generation's convention."""
        protocol = self.protocol_for(role)
        if protocol == PROTOCOL_TRIAL:
            return {
                'v': 1,
                'type': FRAME_TRIAL_STATE,
                'protocol': PROTOCOL_TRIAL,
                'rule': self.rule_id,
                'role': role,
                'session': session_id,
                'n': seq,
                'tick': tick,
                'trial_id': TRIAL_ID,
                'phase': trial_phase(tick),
                'score': int(canonical['value']),
                'device': str(canonical['device']),
                'observed_at': canonical['ts'],
            }
        return {
            'type': FRAME_STATE,
            'protocol': PROTOCOL_STANDARD,
            'rule': self.rule_id,
            'role': role,
            'session': session_id,
            'seq': seq,
            'tick': tick,
            'device': str(canonical['device']),
            'value': int(canonical['value']),
            'observed_at': canonical['ts'],
        }

    def encode_retirement(
        self,
        *,
        session_id: str,
        seq: int,
        last_tick: int | None,
        reason: str,
    ) -> dict[str, Any]:
        """Build the old-rule terminal frame for a retiring trial console."""
        if self.console_protocol != PROTOCOL_TRIAL:
            raise ProtocolMismatch(
                'only the trial-v1 generation defines a trial retirement frame'
            )
        return {
            'v': 1,
            'type': FRAME_TRIAL_RETIRED,
            'protocol': PROTOCOL_TRIAL,
            'rule': self.rule_id,
            'role': ROLE_CONSOLE,
            'session': session_id,
            'n': seq,
            'last_tick': last_tick,
            'reason': reason,
        }

    def encode_pong(self, *, role: str, session_id: str, seq: int) -> dict[str, Any]:
        """Build a pong frame in the session's pinned convention."""
        if self.protocol_for(role) == PROTOCOL_TRIAL:
            return {
                'v': 1,
                'type': FRAME_TRIAL_PONG,
                'protocol': PROTOCOL_TRIAL,
                'session': session_id,
                'n': seq,
            }
        return {
            'type': FRAME_PONG,
            'protocol': PROTOCOL_STANDARD,
            'session': session_id,
            'seq': seq,
        }

    def serialize(self, frame: dict[str, Any]) -> str:
        """Serialize a frame built by this generation."""
        return dumps_frame(frame)

    def parse_client(self, text: str) -> dict[str, Any]:
        """Parse a client frame and check its declared convention.

        The pinned generation is the single interpreter for the session, so a
        frame declaring the other convention is reported via the returned
        ``convention_mismatch`` flag instead of being silently reinterpreted.
        """
        event = loads_frame(text)
        declared = event.get('protocol')
        expected_console = self.console_protocol
        if declared is not None and declared not in (
            PROTOCOL_TRIAL,
            PROTOCOL_STANDARD,
        ):
            raise ValueError(f'unknown frame protocol: {declared!r}')
        mismatch = False
        if declared == PROTOCOL_TRIAL and expected_console != PROTOCOL_TRIAL:
            mismatch = True
        if declared == PROTOCOL_STANDARD and expected_console != PROTOCOL_STANDARD:
            mismatch = True
        event['_convention_mismatch'] = mismatch
        return event


class ProtocolMismatch(RuntimeError):
    """Raised when a frame operation is incompatible with a generation."""


TRIAL_RULE = RuleGeneration(
    generation=1,
    rule_id=TRIAL_RULE_ID,
    console_protocol=PROTOCOL_TRIAL,
    summary='Trial processing rule: legacy trial.state frames for consoles',
)

STANDARD_RULE = RuleGeneration(
    generation=2,
    rule_id=STANDARD_RULE_ID,
    console_protocol=PROTOCOL_STANDARD,
    summary='Current rule: unified standard-v2 state frames for all clients',
)


class RuleRegistry:
    """Thread-free (event-loop) atomic holder of the current rule generation."""

    def __init__(self, initial: RuleGeneration | None = None) -> None:
        self._current: RuleGeneration = initial or TRIAL_RULE
        self._history: list[RuleGeneration] = [self._current]

    @property
    def current(self) -> RuleGeneration:
        """Return the generation that new handshakes must pin."""
        return self._current

    @property
    def history(self) -> tuple[RuleGeneration, ...]:
        """Return all generations published in this process, oldest first."""
        return tuple(self._history)

    def publish(self, rule: RuleGeneration) -> RuleSwitch:
        """Atomically publish a newer generation in place."""
        old = self._current
        if rule.generation <= old.generation:
            raise ValueError(
                'rule generations must increase: '
                f'{old.generation} -> {rule.generation}'
            )
        switch = RuleSwitch(
            old=old.generation,
            new=rule.generation,
            old_rule=old.rule_id,
            new_rule=rule.rule_id,
            changed=True,
            at=time.time(),
        )
        self._current = rule
        self._history.append(rule)
        return switch

    def withdraw_trial(self) -> RuleSwitch:
        """Withdraw the trial rule, moving new console handshakes to standard."""
        if self._current.rule_id == TRIAL_RULE_ID:
            return self.publish(STANDARD_RULE)
        current = self._current
        return RuleSwitch(
            old=current.generation,
            new=current.generation,
            old_rule=current.rule_id,
            new_rule=current.rule_id,
            changed=False,
            at=time.time(),
        )
