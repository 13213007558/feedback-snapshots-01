"""Attribution trace for handshakes, sequenced sends and exit events.

The trace is the single source of truth used to prove that the terminal
record is internally consistent:

* each session has exactly one ``handshake`` carrying its role, route and
  pinned rule generation;
* every ``send`` carries the same attribution and a per-session sequence
  that is a contiguous prefix starting at 1;
* each session has exactly one ``exit`` with matching attribution and a
  close code, ordered after its last send.

The recorder can echo stable ``key=value`` lines to the terminal and/or
append JSON lines to a file.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import sys
import time
from typing import Any, TextIO


@dataclass(frozen=True)
class TraceEvent:
    """One immutable trace record."""

    order: int
    at: float
    event: str
    fields: dict[str, Any]

    def to_json_line(self) -> str:
        """Serialize the record as a single JSON line."""
        payload = {'order': self.order, 'at': self.at, 'event': self.event}
        payload.update(self.fields)
        return json.dumps(payload, ensure_ascii=False, sort_keys=True)

    def to_terminal_line(self) -> str:
        """Render a grep-friendly ``event key=value`` terminal line."""
        parts = [f'event={self.event}']
        for key, value in self.fields.items():
            if isinstance(value, bool):
                rendered = 'true' if value else 'false'
            elif value is None:
                rendered = 'null'
            else:
                rendered = str(value).replace(' ', '_')
            parts.append(f'{key}={rendered}')
        return 'TRACE ' + ' '.join(parts)


class TraceRecorder:
    """Collects trace events in memory and optionally mirrors them."""

    def __init__(
        self,
        *,
        echo: bool = False,
        stream: TextIO | None = None,
        trace_path: str | os.PathLike[str] | None = None,
        pid: int | None = None,
    ) -> None:
        self._events: list[TraceEvent] = []
        self._echo = echo
        self._stream: TextIO = stream if stream is not None else sys.stderr
        self._pid = os.getpid() if pid is None else pid
        self._file: TextIO | None = None
        if trace_path is not None:
            path = Path(trace_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            self._file = path.open('w', encoding='utf-8')

    @property
    def events(self) -> tuple[TraceEvent, ...]:
        """Return all recorded events in emission order."""
        return tuple(self._events)

    def emit(self, event: str, **fields: Any) -> TraceEvent:
        """Record one trace event with attribution fields."""
        record = TraceEvent(
            order=len(self._events) + 1,
            at=time.time(),
            event=event,
            fields={'pid': self._pid, **fields},
        )
        self._events.append(record)
        line = record.to_terminal_line()
        if self._echo:
            self._stream.write(line + '\n')
            self._stream.flush()
        if self._file is not None:
            self._file.write(record.to_json_line() + '\n')
            self._file.flush()
        return record

    def handshake(
        self,
        *,
        session_id: str,
        role: str,
        endpoint: str,
        generation: int,
        rule_id: str,
        protocol: str,
        headers: dict[str, str] | None = None,
    ) -> TraceEvent:
        """Record a completed WebSocket handshake with its attribution."""
        return self.emit(
            'handshake',
            session=session_id,
            role=role,
            endpoint=endpoint,
            gen=generation,
            rule=rule_id,
            protocol=protocol,
            accept_headers=bool(headers),
        )

    def send(
        self,
        *,
        session_id: str,
        role: str,
        generation: int,
        seq: int,
        kind: str,
        size: int,
    ) -> TraceEvent:
        """Record one frame actually written to the client socket."""
        return self.emit(
            'send',
            session=session_id,
            role=role,
            gen=generation,
            seq=seq,
            kind=kind,
            bytes=size,
        )

    def exit(
        self,
        *,
        session_id: str,
        role: str,
        generation: int,
        code: int | None,
        reason: str,
        sent: int,
        received: int,
    ) -> TraceEvent:
        """Record the terminal event of a session with full attribution."""
        return self.emit(
            'exit',
            session=session_id,
            role=role,
            gen=generation,
            code=code if code is not None else 'none',
            reason=reason,
            sent=sent,
            received=received,
        )

    def rule_switch(
        self,
        *,
        old: int,
        new: int,
        old_rule: str,
        new_rule: str,
        changed: bool,
    ) -> TraceEvent:
        """Record an in-place rule generation swap."""
        return self.emit(
            'rule_switch',
            old_gen=old,
            new_gen=new,
            old_rule=old_rule,
            new_rule=new_rule,
            changed=changed,
        )

    def note(self, event: str, **fields: Any) -> TraceEvent:
        """Record an auxiliary event (overflow, mismatch, load phase, ...)."""
        return self.emit(event, **fields)

    def close(self) -> None:
        """Close an optional JSONL sink."""
        if self._file is not None:
            self._file.close()
            self._file = None

    def __enter__(self) -> TraceRecorder:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


@dataclass(frozen=True)
class SessionTraceReport:
    """Consistency result for one session."""

    session_id: str
    role: str
    generation: int
    handshake_order: int
    send_sequences: tuple[int, ...]
    exit_order: int | None
    exit_code: int | str | None
    errors: tuple[str, ...]


@dataclass(frozen=True)
class TraceValidation:
    """Overall trace consistency verdict."""

    ok: bool
    errors: tuple[str, ...]
    sessions: dict[str, SessionTraceReport]
    handshake_count: int
    send_count: int
    exit_count: int

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable summary."""
        return {
            'ok': self.ok,
            'errors': list(self.errors),
            'handshake_count': self.handshake_count,
            'send_count': self.send_count,
            'exit_count': self.exit_count,
            'sessions': {
                sid: {
                    'role': report.role,
                    'gen': report.generation,
                    'send_sequences': list(report.send_sequences),
                    'exit_code': report.exit_code,
                    'errors': list(report.errors),
                }
                for sid, report in self.sessions.items()
            },
        }


def _validate_session(records: list[TraceEvent]) -> SessionTraceReport | None:
    """Validate attribution and sequencing for one session's records."""
    session_id = str(records[0].fields['session'])
    handshakes = [record for record in records if record.event == 'handshake']
    sends = [record for record in records if record.event == 'send']
    exits = [record for record in records if record.event == 'exit']
    errors: list[str] = []

    if len(handshakes) != 1:
        errors.append(f'expected exactly 1 handshake, found {len(handshakes)}')
        return SessionTraceReport(session_id, '', -1, 0, (), None, None, tuple(errors))

    handshake = handshakes[0]
    role = str(handshake.fields.get('role', ''))
    generation = handshake.fields.get('gen')
    endpoint = str(handshake.fields.get('endpoint', ''))
    expected_endpoint = f'/ws/{role}' if role in ('producer', 'console') else None
    if expected_endpoint is not None and endpoint != expected_endpoint:
        errors.append(f'handshake endpoint {endpoint!r} does not match role {role!r}')

    for record in sends + exits:
        for key, expected in (('role', role), ('gen', generation)):
            if record.fields.get(key) != expected:
                errors.append(
                    f'{record.event}#{record.order} attribution {key}='
                    f'{record.fields.get(key)!r} != handshake {expected!r}'
                )

    sequences = tuple(int(record.fields['seq']) for record in sends)
    if sequences != tuple(range(1, len(sequences) + 1)):
        errors.append(f'send sequence is not a contiguous prefix: {sequences!r}')

    exit_order: int | None = None
    exit_code: int | str | None = None
    if len(exits) != 1:
        errors.append(f'expected exactly 1 exit, found {len(exits)}')
    else:
        exit_record = exits[0]
        exit_order = exit_record.order
        exit_code = exit_record.fields.get('code')
        if sends and exit_record.order < sends[-1].order:
            errors.append('exit event is ordered before the last send')
        if handshake.order > exit_record.order:
            errors.append('handshake is not ordered before exit')

    return SessionTraceReport(
        session_id=session_id,
        role=role,
        generation=int(generation) if generation is not None else -1,
        handshake_order=handshake.order,
        send_sequences=sequences,
        exit_order=exit_order,
        exit_code=exit_code,
        errors=tuple(errors),
    )


def _check_switch_order(events: tuple[TraceEvent, ...], errors: list[str]) -> None:
    """Ensure handshakes bracket a changed switch with the pinned generation."""
    switches = [
        record
        for record in events
        if record.event == 'rule_switch' and record.fields.get('changed')
    ]
    for switch in switches:
        old_gen = int(switch.fields['old_gen'])
        new_gen = int(switch.fields['new_gen'])
        for record in events:
            if record.event != 'handshake':
                continue
            gen = int(record.fields['gen'])
            if record.order < switch.order and gen != old_gen:
                errors.append(
                    f'handshake#{record.order} before switch pinned gen {gen}, '
                    f'expected {old_gen}'
                )
            if record.order > switch.order and gen != new_gen:
                errors.append(
                    f'handshake#{record.order} after switch pinned gen {gen}, '
                    f'expected {new_gen}'
                )


def validate_trace(
    events: list[TraceEvent] | tuple[TraceEvent, ...],
) -> TraceValidation:
    """Verify handshake/sequence/exit attribution consistency."""
    event_tuple = tuple(events)
    errors: list[str] = []
    by_session: dict[str, list[TraceEvent]] = {}
    for record in event_tuple:
        session_id = record.fields.get('session')
        if session_id is not None:
            by_session.setdefault(str(session_id), []).append(record)

    reports: dict[str, SessionTraceReport] = {}
    handshake_count = 0
    send_count = 0
    exit_count = 0
    for session_id, records in sorted(by_session.items()):
        report = _validate_session(records)
        assert report is not None
        reports[session_id] = report
        handshake_count += sum(r.event == 'handshake' for r in records)
        send_count += sum(r.event == 'send' for r in records)
        exit_count += sum(r.event == 'exit' for r in records)
        errors.extend(f'{session_id}: {message}' for message in report.errors)

    _check_switch_order(event_tuple, errors)
    return TraceValidation(
        ok=not errors,
        errors=tuple(errors),
        sessions=reports,
        handshake_count=handshake_count,
        send_count=send_count,
        exit_count=exit_count,
    )
