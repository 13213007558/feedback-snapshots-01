"""Offline checks for the pure reconciliation and rate-binning logic."""
from __future__ import annotations

import time

from .model import DEVICES, analyze_run, rate_bins, render_report


def run_selftest() -> int:
    now = time.monotonic()
    wall = time.time()
    sends = []
    execs = []
    skips = []
    samples = []
    events = []
    per_device_count = 40
    gseq = 0
    accept = wall - 30.0
    for device_index, device in enumerate(DEVICES):
        fence = 25
        for dseq in range(1, per_device_count + 1):
            gseq += 1
            accept += 0.01
            sends.append({'kind': 'send', 'gseq': gseq, 'device': device, 'dseq': dseq,
                          'accept_wall': accept, 'confirm_old': True, 'confirm_new': True})
            if dseq <= fence:
                side = 'old'
                start_wall = accept + 0.02 + dseq * 0.001
                skips.append({'kind': 'skip', 'device': device, 'dseq': dseq})
            else:
                side = 'new'
                start_wall = accept + 0.05 + dseq * 0.001
            execs.append({'kind': 'exec', 'device': device, 'dseq': dseq, 'side': side,
                          'start_wall': start_wall, 'finish_wall': start_wall + 0.012,
                          'wait_ms': 20.0 + dseq * 0.01})
    origin = now
    events.append({'kind': 'cancel-sent', 'ts_mono': origin - 0.002, 'ts_wall': wall - 0.01})
    events.append({'kind': 'cancel-ok', 'ts_mono': origin, 'ts_wall': wall,
                   'fence': {d: 25 for d in DEVICES}})
    for i in range(80):
        t = origin - 4.0 + i * 0.1
        base = i * 100
        samples.append({'ts_mono': t, 'ts_wall': wall - 4 + i * 0.1,
                        'old_pub': base, 'old_deliver': base - i * 2, 'old_ack': base - i * 2,
                        'new_pub': base, 'new_deliver': max(0, (i - 30) * 50),
                        'new_ack': max(0, (i - 30) * 50),
                        'old_unacked': 8 if i < 45 else 0, 'new_unacked': 0 if i < 40 else 12,
                        'old_ready': 0, 'new_ready': 0,
                        'old_consumers': 1 if i < 45 else 0, 'new_consumers': 0 if i < 40 else 1})
    verdict = analyze_run(sends, execs, skips, samples, events)
    failed = [c['id'] for c in verdict['checks'] if not c['pass']]
    print('selftest checks:', [(c['id'], c['pass']) for c in verdict['checks']])
    if failed:
        print('SELFTEST FAIL', failed)
        return 1
    analysis = rate_bins(samples, origin, [('old_publish_rate', 'old_pub')])
    assert analysis['bins'], 'rate bins empty'
    report = render_report(verdict, {'run_id': 'selftest', 'generated_utc': 'now',
                                      'brokers': {}, 'pressure': {}, 'service': {},
                                      'params': {}, 'pika_version': 'x', 'python_version': '3'})
    assert 'PASS' in report and 'CancelOk' in report
    order = verdict['per_device'][DEVICES[0]]
    assert order['start_order'] == list(range(1, per_device_count + 1))
    assert order['boundary']['no_overtake'] is True
    print('SELFTEST OK: reconciliation, ordering, SLO and report rendering all pass')
    return 0


if __name__ == '__main__':
    raise SystemExit(run_selftest())
