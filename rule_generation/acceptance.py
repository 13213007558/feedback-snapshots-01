"""End-to-end acceptance scenario for the rule-generation switch.

Drives a real Falcon ASGI app under Uvicorn with real ``websockets`` clients
and verifies every acceptance clause from the incident report:

1. the trial rule is withdrawn in place through ``POST /admin/rules`` while
   the same PID keeps serving;
2. the long-lived old console keeps the ``trial-v1`` convention, receives a
   contiguous per-connection sequence, gets the old-rule terminal frame and
   closes with 1000 with matching attribution;
3. console connections opened after the switch handshake on ``standard-v2``;
4. producer streams stay complete with contiguous ``seq`` and consecutive
   business ticks across the update point;
5. the terminal trace passes the handshake/sequence/exit consistency check;
6. exactly 32 concurrent sessions stay under the 12 MiB backlog budget and
   every session keeps a contiguous sequence.

Run with ``python -m rule_generation.acceptance`` (or the narrative
``python -m rule_generation.demo``). The module also exposes
:func:`run_acceptance` for the test suite and independent probes.
"""

from __future__ import annotations

import asyncio
from contextlib import suppress
import json
import os
import resource
import tempfile
import time
from typing import Any, cast
import urllib.request

from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed

from .backlog import MIB
from .server import start_server
from .service import RuleSwitchService
from .trace import validate_trace

ACCEPTANCE_LIMIT_BYTES = 12 * MIB


class WsClient:
    """A real WebSocket client collecting decoded text frames.

    The modern ``websockets`` asyncio client ends its async iterator quietly
    on a clean close, so closure is tracked via the collector task completion
    and the connection's observed ``close_code`` rather than relying on an
    exception escaping the iteration.
    """

    def __init__(self, uri: str) -> None:
        self.uri = uri
        self.ws: Any = None
        self.frames: list[dict[str, Any]] = []
        self.close_exc: BaseException | None = None
        self.headers: dict[str, str] = {}
        self.closed_event = asyncio.Event()
        self._task: asyncio.Task[None] | None = None

    async def connect(self) -> WsClient:
        self.ws = await connect(self.uri, max_size=None)
        response_headers = getattr(self.ws.response, 'headers', None)
        if response_headers is not None:
            self.headers = {
                str(name).lower(): str(value)
                for name, value in response_headers.raw_items()
            }
        self._task = asyncio.create_task(self._collect(), name='acceptance-client')
        return self

    async def _collect(self) -> None:
        try:
            async for message in self.ws:
                if isinstance(message, bytes):
                    message = message.decode('utf-8')
                self.frames.append(json.loads(message))
        except ConnectionClosed as ex:
            self.close_exc = ex
        except Exception as ex:  # noqa: BLE001 - recorded as the close cause
            self.close_exc = ex
        finally:
            if self.close_exc is None and self.ws is not None:
                observed = getattr(self.ws, 'close_code', None)
                if observed is not None:
                    self.close_exc = _CleanClose(int(observed))
            self.closed_event.set()

    async def send_json(self, payload: dict[str, Any]) -> None:
        assert self.ws is not None
        await self.ws.send(json.dumps(payload))

    async def close(self, code: int = 1000, reason: str = 'client_done') -> None:
        if self.ws is not None:
            with suppress(Exception):
                await self.ws.close(code, reason)
        if self._task is not None:
            with suppress(Exception):
                await asyncio.wait_for(self._task, timeout=3.0)

    def is_closed(self) -> bool:
        """Return True once the collector observed the connection close."""
        return self.closed_event.is_set()

    @property
    def close_code(self) -> int | None:
        if isinstance(self.close_exc, ConnectionClosed):
            return self.close_exc.code
        if isinstance(self.close_exc, _CleanClose):
            return self.close_exc.code
        if self.ws is not None:
            return getattr(self.ws, 'close_code', None)
        return None


class _CleanClose(Exception):
    """Marker for a clean close observed through iterator completion."""

    def __init__(self, code: int) -> None:
        self.code = code
        super().__init__(f'clean close {code}')


def _http_get_json_sync(url: str, timeout: float = 5.0) -> dict[str, Any]:
    with urllib.request.urlopen(url, timeout=timeout) as response:  # noqa: S310
        return cast('dict[str, Any]', json.loads(response.read().decode('utf-8')))


def _http_get_text_sync(url: str, timeout: float = 5.0) -> str:
    with urllib.request.urlopen(url, timeout=timeout) as response:  # noqa: S310
        body: bytes = response.read()
        return body.decode('utf-8')


def _http_post_json_sync(
    url: str, payload: dict[str, Any], timeout: float = 5.0
) -> dict[str, Any]:
    data = json.dumps(payload).encode('utf-8')
    request = urllib.request.Request(
        url,
        data=data,
        headers={'Content-Type': 'application/json'},
        method='POST',
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        return cast('dict[str, Any]', json.loads(response.read().decode('utf-8')))


async def http_get_json(url: str, timeout: float = 5.0) -> dict[str, Any]:
    """JSON GET off the event loop so the co-hosted Uvicorn keeps serving."""
    return await asyncio.to_thread(_http_get_json_sync, url, timeout)


async def http_get_text(url: str, timeout: float = 5.0) -> str:
    """Text GET off the event loop."""
    return await asyncio.to_thread(_http_get_text_sync, url, timeout)


async def http_post_json(
    url: str, payload: dict[str, Any], timeout: float = 5.0
) -> dict[str, Any]:
    """JSON POST off the event loop (the in-place control switch)."""
    return await asyncio.to_thread(_http_post_json_sync, url, payload, timeout)


async def wait_until(
    predicate: Any, timeout: float = 8.0, interval: float = 0.01
) -> None:
    """Poll ``predicate()`` until truthy or raise ``TimeoutError``."""
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if predicate():
            return
        await asyncio.sleep(interval)
    raise TimeoutError('condition was not reached before the deadline')


def sequence_report(frames: list[dict[str, Any]], key: str = 'seq') -> dict[str, Any]:
    """Check that the server send sequence is a contiguous 1..N prefix."""
    sequences = [int(frame[key]) for frame in frames if key in frame]
    expected = list(range(1, len(sequences) + 1))
    return {
        'count': len(frames),
        'numbered': len(sequences),
        'contiguous': sequences == expected,
        'sequences': sequences,
    }


def tick_report(frames: list[dict[str, Any]]) -> dict[str, Any]:
    """Check that business ticks of state frames form a consecutive run."""
    ticks = [int(frame['tick']) for frame in frames if frame.get('type') == 'state']
    if not ticks:
        return {'ticks': [], 'consecutive': False, 'gaps': []}
    gaps = [b - a for a, b in zip(ticks, ticks[1:]) if b - a != 1]
    return {
        'ticks': ticks,
        'first': ticks[0],
        'last': ticks[-1],
        'consecutive': not gaps,
        'gaps': gaps,
    }


def rss_max_mib() -> float:
    """Return peak resident set size in MiB (ru_maxrss is KiB on Linux)."""
    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if os.name == 'darwin':
        return round(usage / MIB, 2)
    return round(usage / 1024, 2)


async def run_acceptance(
    *,
    host: str = '127.0.0.1',
    port: int = 0,
    tick_interval: float = 0.015,
    min_frames: int = 8,
    switch_settle: float = 0.35,
    load_sessions: int = 32,
    load_duration: float = 2.2,
    load_min_frames: int = 6,
    echo_trace: bool = True,
    trace_path: str | None = None,
) -> dict[str, Any]:
    """Run the full acceptance scenario and return a structured report."""
    started = time.monotonic()
    checks: list[dict[str, Any]] = []

    def check(name: str, condition: bool, detail: Any = None) -> bool:
        checks.append({'name': name, 'ok': bool(condition), 'detail': detail})
        if not condition:
            print(f'CHECK FAILED: {name} :: {detail}', flush=True)
        return bool(condition)

    if trace_path is None:
        trace_path = os.path.join(
            tempfile.gettempdir(),
            f'rule_generation_trace_{os.getpid()}_{int(started * 1000)}.jsonl',
        )

    service = RuleSwitchService(
        tick_interval=tick_interval,
        echo_trace=echo_trace,
        trace_path=trace_path,
    )
    app = service.create_app()
    trace = service.trace
    report: dict[str, Any] = {
        'ok': False,
        'pid': os.getpid(),
        'checks': checks,
        'trace_path': trace_path,
        'rss_max_mib': None,
    }

    async with start_server(app, host=host, port=port, log_level='error') as (
        base_url,
        actual_port,
        _server,
    ):
        ws_base = f'ws://{host}:{actual_port}'
        service.hub.start_feed()
        await asyncio.sleep(0.05)

        status_before = await http_get_json(f'{base_url}/status')
        check(
            'status_reports_generation_1_before_switch',
            status_before['current_generation'] == 1
            and status_before['current_rule'] == 'trial-v1',
            status_before.get('current_rule'),
        )

        # ---- Phase A: one long-lived old console + three producers --------
        old_console = await WsClient(f'{ws_base}/ws/console').connect()
        producers = [
            await WsClient(f'{ws_base}/ws/producer').connect() for _ in range(3)
        ]

        await wait_until(
            lambda: len(old_console.frames) >= min_frames
            and all(len(client.frames) >= min_frames for client in producers),
            timeout=10,
        )
        await asyncio.sleep(switch_settle)

        old_session = str(old_console.frames[0].get('session'))
        old_seq = sequence_report(old_console.frames, key='n')
        check(
            'old_console_handshake_headers_pin_gen1_trial',
            old_console.headers.get('x-rule-generation') == '1'
            and old_console.headers.get('x-wire-protocol') == 'trial-v1'
            and old_console.headers.get('x-endpoint') == '/ws/console'
            and old_console.headers.get('x-session-id') == old_session,
            old_console.headers,
        )
        check(
            'old_console_trial_sequence_contiguous_before_switch',
            old_seq['contiguous'],
            old_seq['sequences'],
        )

        switch_response = await http_post_json(
            f'{base_url}/admin/rules', {'action': 'withdraw_trial'}
        )
        switch = switch_response['switch']
        check(
            'withdraw_switches_generation_in_place',
            switch['changed'] is True
            and switch['old_generation'] == 1
            and switch['new_generation'] == 2
            and old_session in switch_response['retired_console_sessions'],
            switch,
        )

        await wait_until(old_console.is_closed, timeout=8)
        await asyncio.sleep(0.15)

        old_frames = old_console.frames
        old_all_trial = all(
            frame.get('protocol') == 'trial-v1' and frame.get('v') == 1
            for frame in old_frames
        )
        old_seq_final = sequence_report(old_frames, key='n')
        last_frame = old_frames[-1] if old_frames else {}
        check(
            'old_console_keeps_trial_convention_until_end',
            old_all_trial,
            [frame.get('type') for frame in old_frames],
        )
        check(
            'old_console_sequence_contiguous_through_terminal',
            old_seq_final['contiguous']
            and old_seq_final['numbered'] == len(old_frames),
            old_seq_final['sequences'],
        )
        check(
            'old_console_ends_with_original_rule_terminal_frame',
            last_frame.get('type') == 'trial.retired'
            and last_frame.get('n') == len(old_frames)
            and last_frame.get('session') == old_session,
            last_frame,
        )
        check(
            'old_console_exit_close_code_1000',
            old_console.close_code == 1000,
            {'code': old_console.close_code, 'exc': repr(old_console.close_exc)},
        )
        report['old_console'] = {
            'session': old_session,
            'handshake_headers': old_console.headers,
            'frame_count': len(old_frames),
            'frame_types': [frame.get('type') for frame in old_frames],
            'sequence': old_seq_final['sequences'],
            'last_frame': last_frame,
            'close_code': old_console.close_code,
        }

        # ---- New console after the switch must speak standard-v2 ----------
        new_console = await WsClient(f'{ws_base}/ws/console').connect()
        await wait_until(lambda: len(new_console.frames) >= min_frames, timeout=8)
        check(
            'new_console_handshake_pins_generation_2_standard',
            new_console.headers.get('x-rule-generation') == '2'
            and new_console.headers.get('x-wire-protocol') == 'standard-v2'
            and new_console.headers.get('x-endpoint') == '/ws/console',
            new_console.headers,
        )
        await new_console.send_json({'type': 'ping'})
        await wait_until(
            lambda: any(frame.get('type') == 'pong' for frame in new_console.frames),
            timeout=5,
        )
        new_seq = sequence_report(new_console.frames, key='seq')
        new_all_standard = all(
            frame.get('protocol') == 'standard-v2' and 'v' not in frame
            for frame in new_console.frames
        )
        check(
            'new_console_standard_sequence_contiguous_with_pong',
            new_seq['contiguous'],
            new_seq['sequences'],
        )
        check('new_console_uses_current_standard_convention', new_all_standard)
        report['new_console'] = {
            'session': new_console.frames[0].get('session'),
            'frame_count': len(new_console.frames),
            'sequence': new_seq['sequences'],
        }

        # ---- Producers stay complete across the update point --------------
        producer_reports = []
        for index, client in enumerate(producers):
            await asyncio.sleep(0.1)
            seq_info = sequence_report(client.frames, key='seq')
            tick_info = tick_report(client.frames)
            check(
                f'producer_{index}_send_sequence_contiguous',
                seq_info['contiguous'],
                seq_info['sequences'][-20:],
            )
            check(
                f'producer_{index}_ticks_complete_across_switch',
                tick_info['consecutive'] and len(tick_info['ticks']) >= min_frames,
                {k: v for k, v in tick_info.items() if k != 'ticks'},
            )
            producer_reports.append(
                {
                    'frame_count': len(client.frames),
                    'sequence_contiguous': seq_info['contiguous'],
                    'ticks_first_last': [tick_info['first'], tick_info['last']],
                    'ticks_consecutive': tick_info['consecutive'],
                }
            )
        report['producers'] = producer_reports

        # Tear down phase A clients and wait for attributed exits.
        await new_console.close()
        for client in producers:
            await client.close()
        await old_console.close()
        await service.hub.wait_sessions_empty(timeout=5)

        status_after_switch = await http_get_json(f'{base_url}/status')
        check(
            'status_page_now_reports_current_generation_2',
            status_after_switch['current_generation'] == 2
            and status_after_switch['current_rule'] == 'standard-v2',
            status_after_switch.get('current_rule'),
        )

        # ---- Phase B: exactly 32 concurrent sessions under load ----------
        load_clients: list[WsClient] = []
        role_plan = ['producer'] * (load_sessions // 2) + ['console'] * (
            load_sessions - load_sessions // 2
        )
        for role in role_plan:
            load_clients.append(await WsClient(f'{ws_base}/ws/{role}').connect())

        await wait_until(
            lambda: all(
                len(client.frames) >= load_min_frames for client in load_clients
            ),
            timeout=12,
        )

        load_peak = 0
        sampler_stop = asyncio.Event()

        async def sample_backlog() -> None:
            nonlocal load_peak
            while not sampler_stop.is_set():
                load_peak = max(load_peak, service.hub.budget.total)
                await asyncio.sleep(0.005)

        sampler = asyncio.create_task(sample_backlog())
        load_started = time.monotonic()
        await asyncio.sleep(load_duration)
        # Re-applying the withdrawal is idempotent and must not disturb gen-2
        # sessions or retire anything.
        second_switch = await http_post_json(
            f'{base_url}/admin/rules', {'action': 'withdraw_trial'}
        )
        check(
            'repeated_withdraw_is_idempotent',
            second_switch['switch']['changed'] is False
            and second_switch['switch']['new_generation'] == 2,
            second_switch['switch'],
        )
        await asyncio.sleep(0.25)
        sampler_stop.set()
        await sampler
        load_elapsed = time.monotonic() - load_started
        load_peak = max(load_peak, service.hub.budget.total, service.hub.budget.peak)

        load_seq_ok = True
        load_tick_ok = True
        per_client = []
        for index, client in enumerate(load_clients):
            seq_info = sequence_report(client.frames, key='seq')
            tick_info = tick_report(client.frames)
            load_seq_ok = load_seq_ok and seq_info['contiguous']
            load_tick_ok = load_tick_ok and tick_info['consecutive']
            per_client.append(
                {
                    'role': role_plan[index],
                    'frames': len(client.frames),
                    'seq_contiguous': seq_info['contiguous'],
                    'ticks_consecutive': tick_info['consecutive'],
                    'ticks': len(tick_info['ticks']),
                }
            )

        check('load_32_sessions_all_sequences_contiguous', load_seq_ok, per_client[:3])
        check('load_32_sessions_all_ticks_consecutive', load_tick_ok, per_client[:3])
        check(
            'load_backlog_below_12mib',
            load_peak < ACCEPTANCE_LIMIT_BYTES,
            {
                'peak_backlog_bytes': load_peak,
                'limit_bytes': ACCEPTANCE_LIMIT_BYTES,
                'budget_peak': service.hub.budget.peak,
            },
        )
        report['load'] = {
            'sessions': load_sessions,
            'role_split': {
                'producer': role_plan.count('producer'),
                'console': role_plan.count('console'),
            },
            'duration_seconds': round(load_elapsed, 3),
            'feed_ticks': service.hub.tick,
            'peak_backlog_bytes': load_peak,
            'budget_peak_bytes': service.hub.budget.peak,
            'limit_bytes': ACCEPTANCE_LIMIT_BYTES,
            'backlog_under_limit': load_peak < ACCEPTANCE_LIMIT_BYTES,
            'all_sequences_contiguous': load_seq_ok,
            'all_ticks_consecutive': load_tick_ok,
            'per_client_sample': per_client[:5],
        }
        report['rss_max_mib'] = rss_max_mib()

        for client in load_clients:
            await client.close()
        await service.hub.wait_sessions_empty(timeout=8)

        # ---- Trace-wide attribution consistency --------------------------
        validation = validate_trace(trace.events)
        report['trace_validation'] = validation.as_dict()
        check(
            'trace_handshake_seq_exit_consistent',
            validation.ok,
            list(validation.errors)[:10],
        )
        check(
            'trace_records_expected_session_counts',
            validation.handshake_count >= 1 + 3 + 1 + load_sessions
            and validation.exit_count >= 1 + 3 + 1 + load_sessions,
            {
                'handshakes': validation.handshake_count,
                'exits': validation.exit_count,
                'sessions': len(validation.sessions),
            },
        )

    await service.hub.stop_feed()
    service.trace.close()
    report['elapsed_seconds'] = round(time.monotonic() - started, 3)
    report['ok'] = all(item['ok'] for item in checks)
    return report


def render_summary(report: dict[str, Any]) -> str:
    """Render the human-readable terminal acceptance summary."""
    lines = ['', '================ RULE GENERATION ACCEPTANCE ================']
    lines.append(
        f"pid={report['pid']} elapsed={report['elapsed_seconds']}s "
        f"rss_max={report['rss_max_mib']} MiB trace={report['trace_path']}"
    )
    old = report.get('old_console')
    if old:
        lines.append(
            f"old_console session={old['session']} gen=1 frames={old['frame_count']} "
            f"last={old['last_frame'].get('type')} close={old['close_code']} "
            f"seq={old['sequence'][-5:]}"
        )
    new = report.get('new_console')
    if new:
        lines.append(
            f"new_console session={new['session']} gen=2 frames={new['frame_count']}"
        )
    for index, producer in enumerate(report.get('producers', [])):
        lines.append(
            f"producer[{index}] frames={producer['frame_count']} "
            f"seq_ok={producer['sequence_contiguous']} "
            f"ticks={producer['ticks_first_last']} "
            f"consecutive={producer['ticks_consecutive']}"
        )
    load = report.get('load')
    if load:
        lines.append(
            f"load sessions={load['sessions']} ticks={load['feed_ticks']} "
            f"peak_backlog={load['peak_backlog_bytes']}B "
            f"(< {ACCEPTANCE_LIMIT_BYTES // MIB} MiB: "
            f"{load['backlog_under_limit']}) "
            f"seq_ok={load['all_sequences_contiguous']} "
            f"ticks_ok={load['all_ticks_consecutive']}"
        )
    validation = report.get('trace_validation', {})
    lines.append(
        f"trace validation ok={validation.get('ok')} "
        f"handshakes={validation.get('handshake_count')} "
        f"sends={validation.get('send_count')} exits={validation.get('exit_count')}"
    )
    failed = [item for item in report['checks'] if not item['ok']]
    for item in report['checks']:
        lines.append(f"  [{'PASS' if item['ok'] else 'FAIL'}] {item['name']}")
    lines.append(
        'ACCEPTANCE_OK' if report['ok'] and not failed else 'ACCEPTANCE_FAILED'
    )
    lines.append('==========================================================')
    return '\n'.join(lines)


def main(argv: list[str] | None = None) -> int:
    """CLI entry: run the acceptance scenario and return the process code."""
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tick-interval', type=float, default=0.015)
    parser.add_argument('--load-sessions', type=int, default=32)
    parser.add_argument('--load-duration', type=float, default=2.2)
    parser.add_argument('--quiet-trace', action='store_true')
    args = parser.parse_args(argv)

    report = asyncio.run(
        run_acceptance(
            tick_interval=args.tick_interval,
            load_sessions=args.load_sessions,
            load_duration=args.load_duration,
            echo_trace=not args.quiet_trace,
        )
    )
    print(render_summary(report), flush=True)
    if not report['ok']:
        print(json.dumps(report, ensure_ascii=False, indent=2, default=str), flush=True)
    return 0 if report['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
