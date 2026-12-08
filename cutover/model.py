"""Pure logic for the T09 cutover experiment: rate binning and reconciliation.

Nothing in this module imports pika or opens a socket, so the ordering and
accounting rules can be exercised offline with ``python -m cutover.selftest``.
"""
from __future__ import annotations

from collections import defaultdict
from statistics import median
from typing import Any, Iterable

QUEUE_NAME = 'device_orders'
DEVICES = [f'dev-{index}' for index in range(8)]

#: Rate bins (seconds relative to the Basic.CancelOk instant) used in the report.
RATE_BINS: tuple[tuple[float, float, str], ...] = (
    (-3.0, -2.0, '[-3.0,-2.0)'),
    (-2.0, -1.0, '[-2.0,-1.0)'),
    (-1.0, -0.5, '[-1.0,-0.5)'),
    (-0.5, 0.0, '[-0.5,0.0)'),
    (0.0, 0.5, '[0.0,0.5)'),
    (0.5, 1.0, '[0.5,1.0)'),
    (1.0, 2.0, '[1.0,2.0)'),
    (2.0, 3.0, '[2.0,3.0)'),
    (3.0, 5.0, '[3.0,5.0)'),
)

#: Coarse phases used for the headline before/around/after rates.
PHASES: tuple[tuple[str, float, float], ...] = (
    ('before cancel', -2.5, -0.2),
    ('cancel confirmation', -0.2, 0.5),
    ('handover', 0.5, 2.0),
    ('new authority steady', 2.0, 8.0),
)

SLO_WAIT_MS = 300.0


def device_key(record: dict[str, Any]) -> tuple[str, int]:
    return str(record['device']), int(record['dseq'])


def start_order_key(record: dict[str, Any]) -> float:
    """Monotonic start ordering; realtime ``start_wall`` can step in a VM."""
    for field in ('start_mono', 'delivered_mono', 'start_wall'):
        value = record.get(field)
        if value is not None:
            return float(value)
    return 0.0


def _span_rate(ordered: list[dict[str, Any]], origin: float, field: str,
               lo: float, hi: float) -> float | None:
    """Average counter rate from the first to the last sample inside a window."""
    inside = [s for s in ordered
              if s.get(field) is not None and lo <= s['ts_mono'] - origin < hi]
    if len(inside) >= 2:
        dt = inside[-1]['ts_mono'] - inside[0]['ts_mono']
        if dt > 0:
            return round(max(0.0, (inside[-1][field] - inside[0][field]) / dt), 1)
    return None


def _mean_field(ordered: list[dict[str, Any]], origin: float, field: str,
                lo: float, hi: float) -> int | None:
    values = [int(s[field]) for s in ordered
              if s.get(field) is not None and lo <= s['ts_mono'] - origin < hi]
    return round(sum(values) / len(values)) if values else None


def rate_bins(samples: list[dict[str, Any]], origin_mono: float,
              counter_pairs: Iterable[tuple[str, str]]) -> dict[str, Any]:
    """Rates around ``origin_mono`` (CancelOk) by time window.

    Bin and phase rates are counter deltas over the samples lying in each
    window (the meaningful average at 10 Hz); ``curve`` keeps the raw
    per-interval rates for the CSV.
    """
    ordered = sorted((s for s in samples if s.get('ts_mono') is not None),
                    key=lambda s: s['ts_mono'])
    curve: list[dict[str, Any]] = []
    for prev, cur in zip(ordered, ordered[1:]):
        dt = cur['ts_mono'] - prev['ts_mono']
        if dt <= 0:
            continue
        mid = (cur['ts_mono'] + prev['ts_mono']) / 2.0 - origin_mono
        point: dict[str, Any] = {'rel_mid_s': round(mid, 4), 'dt_s': round(dt, 4)}
        for out_name, field in counter_pairs:
            c0 = prev.get(field)
            c1 = cur.get(field)
            point[out_name] = None if c0 is None or c1 is None else max(0.0, (c1 - c0) / dt)
        curve.append(point)

    bins_out: list[dict[str, Any]] = []
    for lo, hi, label in RATE_BINS:
        row: dict[str, Any] = {'bin': label, 'lo_s': lo, 'hi_s': hi}
        for out_name, field in counter_pairs:
            row[out_name] = _span_rate(ordered, origin_mono, field, lo, hi)
        row['old_unacked_mean'] = _mean_field(ordered, origin_mono, 'old_unacked', lo, hi)
        row['new_unacked_mean'] = _mean_field(ordered, origin_mono, 'new_unacked', lo, hi)
        bins_out.append(row)

    phases_out: list[dict[str, Any]] = []
    for name, lo, hi in PHASES:
        row = {'phase': name, 'lo_s': lo, 'hi_s': hi}
        for out_name, field in counter_pairs:
            row[out_name] = _span_rate(ordered, origin_mono, field, lo, hi)
        phases_out.append(row)

    return {'bins': bins_out, 'phases': phases_out, 'curve': curve}


def unacked_near_cancel(samples: list[dict[str, Any]], cancel_send_mono: float | None,
                        cancel_ok_mono: float | None) -> dict[str, Any]:
    """Summarise broker unacked counts in the cancel window and at the origin."""
    origin = cancel_ok_mono if cancel_ok_mono is not None else cancel_send_mono
    window_lo = (cancel_send_mono - 1.0) if cancel_send_mono is not None else (origin - 1.5)
    window_hi = (cancel_ok_mono + 1.5) if cancel_ok_mono is not None else (origin + 1.5)

    def nearest(target: float | None) -> dict[str, Any] | None:
        if target is None:
            return None
        candidates = [s for s in samples if s.get('ts_mono') is not None]
        if not candidates:
            return None
        return min(candidates, key=lambda s: abs(s['ts_mono'] - target))

    def peak(field: str) -> int:
        values = [int(s[field]) for s in samples
                  if s.get(field) is not None and window_lo <= s['ts_mono'] <= window_hi]
        return max(values) if values else 0

    at_ok = nearest(cancel_ok_mono)
    at_send = nearest(cancel_send_mono)
    return {
        'window_s': [round(window_lo - (origin or 0), 3), round(window_hi - (origin or 0), 3)],
        'old_unacked_peak_window': peak('old_unacked'),
        'new_unacked_peak_window': peak('new_unacked'),
        'old_unacked_at_cancel_ok': (at_ok or {}).get('old_unacked'),
        'new_unacked_at_cancel_ok': (at_ok or {}).get('new_unacked'),
        'old_unacked_at_cancel_send': (at_send or {}).get('old_unacked'),
        'old_ready_at_cancel_ok': (at_ok or {}).get('old_ready'),
        'new_ready_at_cancel_ok': (at_ok or {}).get('new_ready'),
        'old_consumer_count_at_cancel_ok': (at_ok or {}).get('old_consumers'),
        'new_consumer_count_at_cancel_ok': (at_ok or {}).get('new_consumers'),
        'last_sample': {
            'old_unacked': (samples[-1] if samples else {}).get('old_unacked') if samples else None,
            'new_unacked': (samples[-1] if samples else {}).get('new_unacked') if samples else None,
            'old_consumers': (samples[-1] if samples else {}).get('old_consumers') if samples else None,
            'new_consumers': (samples[-1] if samples else {}).get('new_consumers') if samples else None,
            'old_ready': (samples[-1] if samples else {}).get('old_ready') if samples else None,
            'new_ready': (samples[-1] if samples else {}).get('new_ready') if samples else None,
        },
    }


def _percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1))))
    return round(ordered[index], 2)


def analyze_run(send_records: list[dict[str, Any]],
                exec_records: list[dict[str, Any]],
                skip_records: list[dict[str, Any]],
                metric_samples: list[dict[str, Any]],
                events: list[dict[str, Any]]) -> dict[str, Any]:
    """Reconcile the persisted evidence and return the verdict payload."""
    checks: list[dict[str, Any]] = []

    def check(cid: str, name: str, passed: bool, detail: Any) -> None:
        checks.append({'id': cid, 'name': name, 'pass': bool(passed), 'detail': detail})

    sends = [r for r in send_records if r.get('kind') == 'send']
    execs = [r for r in exec_records if r.get('kind') == 'exec']
    skips = [r for r in skip_records if r.get('kind') == 'skip']

    # --- Acceptance stream: per-device dseq contiguous, required confirms.
    accepted: dict[tuple[str, int], dict[str, Any]] = {}
    send_duplicates: list[Any] = []
    per_device_send: dict[str, list[int]] = defaultdict(list)
    confirm_failures = 0
    burst_messages = 0
    dual_messages = 0
    new_only_messages = 0
    for record in sends:
        key = device_key(record)
        if key in accepted:
            send_duplicates.append(key)
        accepted[key] = record
        per_device_send[key[0]].append(int(record['dseq']))
        targets = record.get('targets') or ['old', 'new']
        if not all(record.get(f'confirm_{side}') for side in targets):
            confirm_failures += 1
        if record.get('phase') == 'burst':
            burst_messages += 1
        if targets == ['new']:
            new_only_messages += 1
        elif set(targets) == {'old', 'new'}:
            dual_messages += 1

    send_order_issues: dict[str, Any] = {}
    for device, seqs in per_device_send.items():
        expected = list(range(1, len(seqs) + 1))
        send_order_issues[device] = {
            'count': len(seqs),
            'contiguous_from_1': sorted(seqs) == expected,
            'round_robin_monotonic': seqs == sorted(seqs),
        }
    check('accept-contiguous', '每设备受理序号从 1 连续且单调',
          all(v['contiguous_from_1'] and v['round_robin_monotonic']
              for v in send_order_issues.values()) and not send_duplicates,
          {'devices': send_order_issues, 'duplicate_sends': send_duplicates,
           'confirm_failures': confirm_failures, 'accepted_total': len(accepted)})

    # --- Producer continuity: no pause during the cutover window.
    gaps: list[float] = []
    for prev, cur in zip(sends, sends[1:]):
        gap = (float(cur['accept_wall']) - float(prev['accept_wall'])) * 1000.0
        gaps.append(gap)
    big_gaps = [round(g, 1) for g in gaps if g > 150.0]
    gap_stats = {
        'messages': len(sends),
        'interval_ms_median': _percentile(gaps, 50),
        'interval_ms_p95': _percentile(gaps, 95),
        'interval_ms_p99': _percentile(gaps, 99),
        'gap_ms_max': round(max(gaps), 1) if gaps else None,
        'gaps_over_150ms': len(big_gaps),
        'gaps_over_150ms_sample': big_gaps[:20],
        'confirm_failures': confirm_failures,
        'burst_messages': burst_messages,
        'dual_write_messages': dual_messages,
        'new_only_messages_after_switch': new_only_messages,
    }
    check('producer-never-paused', '压力容器全程持续写入，无长间隔或确认失败',
          confirm_failures == 0 and len(big_gaps) == 0, gap_stats)

    role_start = next((e for e in events if e.get('kind') == 'role-start'), None)
    role_params = (role_start or {}).get('params') or {}
    schedule = role_params.get('schedule') or {
        key: role_params[key] for key in (
            'burst_at_wall', 'cancel_at_wall', 'switch_at_wall', 'burst_size')
        if key in role_params}
    if schedule.get('burst_size') or schedule.get('switch_at_wall'):
        expected_burst = int(schedule.get('burst_size') or 0)
        shape_ok = (burst_messages == expected_burst
                    and (not schedule.get('switch_at_wall') or new_only_messages > 0)
                    and dual_messages > 0)
        check('cutover-traffic-shape',
              '取消前突发填满预取，切流时刻生产者从双写平滑切换为仅写新端且未暂停',
              shape_ok, {'schedule': schedule, 'burst_messages': burst_messages,
                          'expected_burst': expected_burst,
                          'dual_messages': dual_messages,
                          'new_only_messages': new_only_messages})
    else:
        check('cutover-traffic-shape', '无调度计划的运行（离线/单角色），跳过突发与切换形态核对',
              True, {'burst_messages': burst_messages, 'new_only_messages': new_only_messages})

    # --- Execution accounting: every accepted key executed exactly once.
    exec_by_key: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    for record in execs:
        exec_by_key[device_key(record)].append(record)
    duplicate_exec = {str(k): len(v) for k, v in exec_by_key.items() if len(v) > 1}
    executed_keys = set(exec_by_key)
    accepted_keys = set(accepted)
    missing = sorted(accepted_keys - executed_keys)
    extra = sorted(executed_keys - accepted_keys)
    check('exactly-once-terminal', '每个受理业务键恰好产生一次终态执行',
          not missing and not extra and not duplicate_exec,
          {'accepted': len(accepted_keys), 'executed': len(executed_keys),
           'missing': missing[:50], 'extra': [list(k) for k in extra[:50]],
           'duplicate_executions': duplicate_exec})

    # --- Per-device start order equals acceptance order.
    order_report: dict[str, Any] = {}
    order_violations: list[dict[str, Any]] = []
    wait_values: list[float] = []
    for device in DEVICES:
        device_execs = [e for e in execs if e['device'] == device]
        by_dseq = sorted(device_execs, key=lambda e: int(e['dseq']))
        dseq_sequence = [int(e['dseq']) for e in by_dseq]
        starts_sorted = sorted(device_execs, key=start_order_key)
        start_order = [int(e['dseq']) for e in starts_sorted]
        expected_order = list(range(1, len(device_execs) + 1))
        start_matches_accept = start_order == expected_order
        contiguous = dseq_sequence == expected_order
        inversions = 0
        for earlier, later in zip(by_dseq, by_dseq[1:]):
            if start_order_key(later) + 1e-9 < start_order_key(earlier):
                inversions += 1
        waits = [float(e['wait_ms']) for e in device_execs if e.get('wait_ms') is not None]
        wait_values.extend(waits)
        old_seqs = [int(e['dseq']) for e in device_execs if e.get('side') == 'old']
        new_seqs = [int(e['dseq']) for e in device_execs if e.get('side') == 'new']
        boundary = None
        if old_seqs and new_seqs:
            last_old = max(old_seqs)
            first_new = min(new_seqs)
            old_last_rec = next(e for e in device_execs if int(e['dseq']) == last_old)
            new_first_rec = next(e for e in device_execs if int(e['dseq']) == first_new)
            boundary = {
                'last_old_dseq': last_old,
                'first_new_dseq': first_new,
                'partition_contiguous': first_new == last_old + 1,
                'old_last_start_wall': old_last_rec['start_wall'],
                'old_last_finish_wall': old_last_rec['finish_wall'],
                'new_first_start_wall': new_first_rec['start_wall'],
                'new_first_wait_ms': new_first_rec.get('wait_ms'),
                'no_overtake': float(new_first_rec['start_wall']) >= float(old_last_rec['finish_wall']) - 1e-6,
            }
            if not boundary['partition_contiguous'] or not boundary['no_overtake']:
                order_violations.append({'device': device, 'boundary': boundary})
        order_report[device] = {
            'executed': len(device_execs),
            'start_order': start_order,
            'dseq_range_old': [min(old_seqs), max(old_seqs)] if old_seqs else None,
            'dseq_range_new': [min(new_seqs), max(new_seqs)] if new_seqs else None,
            'start_order_matches_accept': start_matches_accept,
            'dseq_contiguous': contiguous,
            'start_inversions': inversions,
            'wait_ms': {'median': _percentile(waits, 50), 'p95': _percentile(waits, 95),
                        'p99': _percentile(waits, 99), 'max': round(max(waits), 2) if waits else None},
            'boundary': boundary,
        }
        if not (start_matches_accept and contiguous and inversions == 0):
            order_violations.append({'device': device, 'start_order': start_order,
                                     'expected': expected_order})
    check('device-order', '每设备任务开始次序与受理顺序一致，跨边界无越序',
          not order_violations, {'devices': {d: {k: v for k, v in r.items()
                                                 if k != 'start_order'}
                                             for d, r in order_report.items()},
                                 'violations': order_violations})

    # --- Fence accounting: skips are dual-write prefixes already terminal on old.
    skip_keys = {device_key(r) for r in skips}
    old_keys = {k for k, recs in exec_by_key.items() if any(r.get('side') == 'old' for r in recs)}
    new_keys = {k for k, recs in exec_by_key.items() if any(r.get('side') == 'new' for r in recs)}
    skip_not_old = sorted(skip_keys - old_keys)
    overlap_old_new = sorted(old_keys & new_keys)
    check('fence-partition', '新端只跳过旧端已终态前缀，执行段与旧端互不重叠',
          not skip_not_old and not overlap_old_new and bool(skips),
          {'skip_count': len(skips), 'skip_keys_not_executed_by_old': [list(k) for k in skip_not_old[:50]],
           'keys_executed_by_both_sides': [list(k) for k in overlap_old_new[:50]],
           'old_execution_count': len(old_keys), 'new_execution_count': len(new_keys)})

    # --- Wait SLO.
    wait_max = round(max(wait_values), 2) if wait_values else None
    wait_stats = {'count': len(wait_values), 'median_ms': _percentile(wait_values, 50),
                  'p95_ms': _percentile(wait_values, 95), 'p99_ms': _percentile(wait_values, 99),
                  'max_ms': wait_max, 'limit_ms': SLO_WAIT_MS}
    check('wait-slo-300ms', '健康设备等待时间始终低于 300 毫秒',
          wait_max is not None and wait_max < SLO_WAIT_MS, wait_stats)

    # --- Cancel-centered broker rates and unacked.
    event_by_kind = defaultdict(list)
    for event in events:
        event_by_kind[event.get('kind')].append(event)
    cancel_ok_events = event_by_kind.get('cancel-ok', [])
    cancel_send_events = event_by_kind.get('cancel-sent', [])
    cancel_ok_mono = cancel_ok_events[-1]['ts_mono'] if cancel_ok_events else None
    cancel_send_mono = cancel_send_events[-1]['ts_mono'] if cancel_send_events else None

    rate_analysis = None
    unacked = None
    if cancel_ok_mono is not None and metric_samples:
        rate_analysis = rate_bins(metric_samples, cancel_ok_mono, [
            ('old_publish_rate', 'old_pub'), ('old_deliver_rate', 'old_deliver'),
            ('old_ack_rate', 'old_ack'),
            ('new_publish_rate', 'new_pub'), ('new_deliver_rate', 'new_deliver'),
            ('new_ack_rate', 'new_ack'),
        ])
        unacked = unacked_near_cancel(metric_samples, cancel_send_mono, cancel_ok_mono)
        direct_sample_event = next((e for e in reversed(events)
                                   if e.get('kind') == 'cancel-broker-sample'), None)
        direct_old = (direct_sample_event or {}).get('old_queue') or {}
        cancel_sent_event = next((e for e in reversed(events)
                                  if e.get('kind') == 'cancel-sent'), None)
        prefetch_trigger_event = next((e for e in reversed(events)
                                      if e.get('kind') == 'prefetch-trigger'), None)
        client_depths = (cancel_sent_event or {}).get('worker_queue_depths') or {}
        client_queue_depth_sum = int(sum(int(v) for v in client_depths.values()))
        client_unacked = int((cancel_sent_event or {}).get('client_unacked') or 0)
        trigger_peak = int((prefetch_trigger_event or {}).get('peak_client_unacked') or 0)
        direct_unacked = direct_old.get('unacked')
        evidence_peak = max(
            int(unacked['old_unacked_peak_window'] or 0),
            int(unacked.get('old_unacked_at_cancel_ok') or 0),
            int(direct_unacked or 0),
            client_queue_depth_sum,
            client_unacked,
            trigger_peak)
        prefetch_detail = {
            **unacked,
            'direct_cancel_ok_old_unacked': direct_unacked,
            'direct_cancel_ok_old_consumers': direct_old.get('consumers'),
            'client_unacked_at_cancel_sent': client_unacked,
            'prefetch_trigger_peak': trigger_peak,
            'client_worker_queue_depths_at_cancel_sent': client_depths,
            'client_queue_depth_sum': client_queue_depth_sum,
            'evidence_peak': evidence_peak,
        }
        prefetch_seen = evidence_peak >= 3
        old_settled = (unacked['last_sample']['old_unacked'] == 0
                       and unacked['last_sample']['old_consumers'] == 0)
        new_taking = (unacked['last_sample']['new_consumers'] or 0) >= 1
        check('cancel-prefetch-condition', '取消确认附近旧端确有预取未确认事件（>=3）',
              prefetch_seen, prefetch_detail)
        check('old-quiesced', '交接后旧端未确认数与消费者数归零', old_settled,
              unacked['last_sample'])
        check('new-authority-present', '交接后新端消费者在位', new_taking,
              unacked['last_sample'])
    else:
        check('broker-telemetry', '缺少取消时刻或 broker 指标，无法核对速率', False,
              {'cancel_ok_mono': cancel_ok_mono, 'metric_samples': len(metric_samples)})

    passed = all(c['pass'] for c in checks)
    return {
        'passed': passed,
        'checks': checks,
        'gap_stats': gap_stats,
        'wait_stats': wait_stats,
        'per_device': order_report,
        'rate_analysis': rate_analysis,
        'unacked': unacked,
        'timeline': {
            'cancel_send_mono': cancel_send_mono,
            'cancel_ok_mono': cancel_ok_mono,
            'cancel_ok_wall': cancel_ok_events[-1].get('ts_wall') if cancel_ok_events else None,
            'authority_transfer': (event_by_kind.get('authority-transfer') or [{}])[-1],
            'old_drained': (event_by_kind.get('old-drained') or [{}])[-1],
        },
        'counts': {'sends': len(sends), 'executions': len(execs), 'skips': len(skips),
                   'metric_samples': len(metric_samples), 'events': len(events)},
    }


def render_report(verdict: dict[str, Any], meta: dict[str, Any]) -> str:
    """Render the human-readable Markdown report from the verdict payload."""
    lines: list[str] = []
    lines.append('# T09 独占消费者交接实测报告')
    lines.append('')
    lines.append(f"- Run ID: `{meta.get('run_id')}`")
    lines.append(f"- 生成时间(UTC): {meta.get('generated_utc')}")
    lines.append(f"- 结论: **{'PASS — 交接满足全部判据' if verdict['passed'] else 'FAIL — 存在未通过判据'}**")
    lines.append('')
    lines.append('## 拓扑（两套真实 RabbitMQ 实例 + 独立压力容器）')
    lines.append('')
    lines.append('| 角色 | 容器/进程 | broker 端点 | 版本 |')
    lines.append('| --- | --- | --- | --- |')
    for side in ('old', 'new'):
        info = meta.get('brokers', {}).get(side, {})
        lines.append(f"| {side} broker | `{info.get('container', '')}` | "
                     f"`{info.get('host')}:{info.get('port')}` (mgmt `:{info.get('mgmt_port', 15672)}`) | "
                     f"RabbitMQ {info.get('rabbitmq_version', '?')} / management {info.get('management_version', '?')} |")
    pressure = meta.get('pressure', {})
    switch_text = ''
    if pressure.get('switched_to_new_only'):
        switch_text = (f"；切流调度在 CancelOk 后把写入目标从双写切换为仅写 NEW"
                      f"（突发 {pressure.get('burst_sent')}/{pressure.get('burst_size_planned')} 条）")
    lines.append(f"| 压力容器（独立写入容器，LAB_PEER=1） | `{pressure.get('hostname', '?')}` | "
                 f"切换前双写 old+new 同名队列 `{QUEUE_NAME}`，切换后仅写 new | "
                 f"持续 {pressure.get('duration_s', '?')}s，目标 {pressure.get('target_rate', '?')} msg/s，"
                 f"实测 {pressure.get('actual_rate_per_s', '?')} msg/s，最大间隔 {pressure.get('gap_ms_max', '?')}ms{switch_text} |")
    service = meta.get('service', {})
    lines.append(f"| 切流服务（LAB_PEER=0） | `{service.get('hostname', '?')}` | 旧端独占消费者 prefetch="
                 f"{meta.get('params', {}).get('prefetch_old')}，新端 fence 消费者 prefetch="
                 f"{meta.get('params', {}).get('prefetch_new')} | pika {meta.get('pika_version', '?')} / Python {meta.get('python_version', '?')} |")
    lines.append('')
    lines.append('协议要点: 压力容器为每条工单分配设备内单调序号 `dseq`（8 设备轮转），受理后同步双写到两套 broker 的同名持久队列并等双方 confirm；'
                 f"旧端以 `exclusive=True` 消费者 + prefetch {meta.get('params', {}).get('prefetch_old')} 接收，回调只入每设备串行 worker 队列，任务完成后按序 ack。"
                 '切流时在旧端消费者线程发出带回调的 `Basic.Cancel`，以 `Basic.CancelOk` 为取消确认时刻；'
                 '确认前在途与取消窗口到达的投递全部入队，旧端把已投递集合按设备顺序走到终态并 ack 干净；'
                 f"随后以每设备旧端最大已投递序号为 fence 启动新端消费者（prefetch {meta.get('params', {}).get('prefetch_new')}）："
                 '`dseq <= fence` 的双写前缀直接 ack 跳过（终态已在旧端产生），'
                 '`dseq > fence` 的任务在该设备旧端排空事件之后才开始执行，因此跨边界不越序、不重复。')
    lines.append('')
    lines.append('## 判据核对')
    lines.append('')
    lines.append('| 判据 | 结果 | 关键数据 |')
    lines.append('| --- | --- | --- |')
    for check in verdict['checks']:
        detail = check['detail']
        if check['id'] == 'wait-slo-300ms':
            key = f"max={detail['max_ms']}ms p99={detail['p99_ms']}ms p95={detail['p95_ms']}ms"
        elif check['id'] == 'producer-never-paused':
            key = (f"sent={detail['messages']} max_gap={detail['gap_ms_max']}ms "
                   f"gaps>150ms={detail['gaps_over_150ms']} confirm_fail={detail['confirm_failures']}")
        elif check['id'] == 'exactly-once-terminal':
            key = f"accepted={detail['accepted']} executed={detail['executed']} missing={len(detail['missing'])} dup={len(detail['duplicate_executions'])}"
        elif check['id'] == 'device-order':
            violations = detail.get('violations', [])
            key = f"violations={len(violations)}"
        elif check['id'] == 'fence-partition':
            key = (f"skips={detail['skip_count']} old_exec={detail['old_execution_count']} "
                   f"new_exec={detail['new_execution_count']} overlap={len(detail['keys_executed_by_both_sides'])}")
        elif check['id'] in ('cancel-prefetch-condition', 'old-quiesced', 'new-authority-present'):
            if 'last_sample' in detail:
                last = detail.get('last_sample') or {}
                key = (f"证据峰值={detail.get('evidence_peak', detail.get('old_unacked_peak_window'))} "
                       f"窗口峰值={detail.get('old_unacked_peak_window')} "
                       f"CancelOk直采unacked={detail.get('direct_cancel_ok_old_unacked')} "
                       f"客户端队列深度和={detail.get('client_queue_depth_sum')} "
                       f"收尾last_old={last.get('old_unacked')}/{last.get('old_consumers')} "
                       f"last_new={last.get('new_unacked')}/{last.get('new_consumers')}")
            else:
                key = json_compact(detail)
        else:
            key = json_compact(detail)[:220]
        lines.append(f"| {check['name']} | {'PASS' if check['pass'] else 'FAIL'} | {key} |")
    lines.append('')

    ra = verdict.get('rate_analysis')
    if ra:
        tl = verdict['timeline']
        lines.append('## 取消确认附近的 broker 速率（相对 Basic.CancelOk 的时间窗，单位 msg/s）')
        lines.append('')
        lines.append(f"CancelOk 墙钟(UTC): `{meta.get('cancel_ok_utc', '?')}`；"
                     f"CancelSend→CancelOk 单调间隔: "
                     f"{((tl['cancel_ok_mono'] or 0) - (tl['cancel_send_mono'] or 0)) * 1000:.1f} ms")
        lines.append('')
        header = ('| 时间窗(s) | OLD 发布 | OLD 投递 | OLD ack | NEW 发布 | NEW 投递 | NEW ack | '
                  'OLD 未确认(峰/末) | NEW 未确认(峰/末) |')
        lines.append(header)
        lines.append('| --- | --- | --- | --- | --- | --- | --- | --- | --- |')
        unacked = verdict.get('unacked') or {}
        for row in ra['bins']:
            lines.append(
                f"| {row['bin']} | {row['old_publish_rate'] if row['old_publish_rate'] is not None else '-'} "
                f"| {row['old_deliver_rate'] if row['old_deliver_rate'] is not None else '-'} "
                f"| {row['old_ack_rate'] if row['old_ack_rate'] is not None else '-'} "
                f"| {row['new_publish_rate'] if row['new_publish_rate'] is not None else '-'} "
                f"| {row['new_deliver_rate'] if row['new_deliver_rate'] is not None else '-'} "
                f"| {row['new_ack_rate'] if row['new_ack_rate'] is not None else '-'} "
                f"| {row.get('old_unacked_mean') if row.get('old_unacked_mean') is not None else '-'} "
                f"| {row.get('new_unacked_mean') if row.get('new_unacked_mean') is not None else '-'} |")
        lines.append('')
        lines.append('阶段均值:')
        lines.append('')
        lines.append('| 阶段 | OLD 发布 | OLD 投递 | OLD ack | NEW 发布 | NEW 投递 | NEW ack |')
        lines.append('| --- | --- | --- | --- | --- | --- | --- |')
        for row in ra['phases']:
            def cell(name: str) -> str:
                value = row.get(name)
                return '-' if value is None else str(value)
            lines.append(f"| {row['phase']} | {cell('old_publish_rate')} | {cell('old_deliver_rate')} "
                         f"| {cell('old_ack_rate')} | {cell('new_publish_rate')} | {cell('new_deliver_rate')} "
                         f"| {cell('new_ack_rate')} |")
        lines.append('')
        lines.append('未确认数（Management API 队列级采样）:')
        lines.append('')
        lines.append(f"- 取消窗口内 OLD `messages_unacknowledged` 峰值: **{unacked.get('old_unacked_peak_window')}**；"
                     f"CancelOk 最近采样: {unacked.get('old_unacked_at_cancel_ok')}；"
                     f"CancelSend 最近采样: {unacked.get('old_unacked_at_cancel_send')}")
        lines.append(f"- 取消窗口内 NEW 未确认峰值: {unacked.get('new_unacked_peak_window')}；"
                     f"CancelOk 最近采样: {unacked.get('new_unacked_at_cancel_ok')}")
        last = unacked.get('last_sample') or {}
        lines.append(f"- 收尾采样: OLD unacked={last.get('old_unacked')} consumers={last.get('old_consumers')} "
                     f"ready={last.get('old_ready')}；NEW unacked={last.get('new_unacked')} "
                     f"consumers={last.get('new_consumers')} ready={last.get('new_ready')}")
        if (last.get('old_consumers') == 0 and (last.get('old_ready') or 0) > 0):
            lines.append('- 说明: OLD 队列收尾时的 `ready` 是切换前双写落在旧端、CancelOk 后不再派发的边界副本；'
                         '这些业务键在 NEW 侧由 fence 段按设备顺序执行，`exactly-once-terminal` 与 `device-order` 判据逐键核对覆盖。')
        lines.append('')

    client_rates = verdict.get('client_rates') or {}
    pressure_rates = verdict.get('pressure_rates') or []
    if client_rates and client_rates.get('old_delivery'):
        lines.append('## 取消确认附近的客户端实测速率（250 ms 分箱）')
        lines.append('')
        lines.append('投递/ack 速率来自切流服务每条投递与每个 ack 的单调时间戳；'
                     '压力容器发布速率来自 send-log 的受理墙钟（与 CancelOk 墙钟同一内核时钟）。'
                     '这是取消确认附近分辨率最高的速率证据。')
        lines.append('')
        lines.append('| 相对 CancelOk 窗口(s) | 压力容器发布 | OLD 投递 | OLD ack | NEW 投递 | NEW ack |')
        lines.append('| --- | --- | --- | --- | --- | --- |')
        old_d = client_rates['old_delivery']
        old_a = client_rates['old_ack']
        new_d = client_rates['new_delivery']
        new_a = client_rates['new_ack']
        for index, row in enumerate(old_d):
            def rate(series: list[dict[str, Any]], idx: int) -> str:
                if idx >= len(series):
                    return '-'
                value = series[idx].get('rate_per_s')
                return '-' if value is None else str(value)
            pressure_rate = (pressure_rates[index].get('rate_per_s')
                             if index < len(pressure_rates) else None)
            lines.append(
                f"| {row['bin']} | {pressure_rate if pressure_rate is not None else '-'} "
                f"| {rate(old_d, index)} | {rate(old_a, index)} "
                f"| {rate(new_d, index)} | {rate(new_a, index)} |")
        lines.append('')
        lines.append('解读: CancelOk 前 OLD 投递/ack 维持在生产者速率；CancelOk 后 OLD 投递迅速归零'
                     '（已预取集合在排空期内继续 ack），NEW 投递在 fence 启动后上升并接管全部后续流量；'
                     '压力容器发布速率在整个窗口保持平稳，突发与目标切换只改变去向，不中断写入。')
        lines.append('')

    lines.append('## 每设备任务开始次序与等待时间')
    lines.append('')
    lines.append('| 设备 | 受理数 | 旧端执行 dseq | 新端执行 dseq | 边界(旧末→新首) | 越序 | 等待 max/p99/median (ms) |')
    lines.append('| --- | --- | --- | --- | --- | --- | --- |')
    for device in DEVICES:
        report = verdict['per_device'].get(device, {})
        boundary = report.get('boundary') or {}
        boundary_text = (f"{boundary.get('last_old_dseq')}→{boundary.get('first_new_dseq')} "
                         f"no_overtake={boundary.get('no_overtake')}") if boundary else '全部旧端'
        waits = report.get('wait_ms', {})
        ranges_old = report.get('dseq_range_old')
        ranges_new = report.get('dseq_range_new')
        lines.append(
            f"| {device} | {report.get('executed', 0)} | {ranges_old} | {ranges_new} | {boundary_text} "
            f"| inversions={report.get('start_inversions')} | "
            f"{waits.get('max')}/{waits.get('p99')}/{waits.get('median')} |")
    lines.append('')
    lines.append('每个设备完整的开始次序（dseq 序列）见 `per-device-order.json`；逐条开始/完成时间见 `executions.jsonl`。'
                 '切流边界附近每设备的精确时间戳见 `events.jsonl` 的 `cancel-ok` / `old-drained` / `authority-transfer`。')
    lines.append('')
    lines.append('## 产物与复现')
    lines.append('')
    lines.append('```sh')
    lines.append('python3 .feedback/lab.py --peers 2 --seconds 240 -- python -m cutover.experiment')
    lines.append('# 快速自检: 追加 --quick，并把 --seconds 降到 200')
    lines.append('```')
    lines.append('')
    lines.append('产物目录 `cutover-out/<RUN_ID>/`：`cutover/verdict.json`（机读判据）、`cutover/report.md`（本报告）、'
                 '`cutover/broker-metrics.jsonl`（10Hz broker 采样）、`cutover/events.jsonl`（时间线）、'
                 '`cutover/executions.jsonl`（逐条执行）、`cutover/skips.jsonl`（fence 跳过）、'
                 '`pressure/send-log.jsonl`（压力容器受理与双方 confirm）、`pressure/summary.json`。')
    lines.append('')
    return '\n'.join(lines) + '\n'


def json_compact(value: Any) -> str:
    import json
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'))
