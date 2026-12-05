#!/usr/bin/env python3
"""Replay the pyu2f authentication forensics scenarios and write reports.

Run from the repository root with the project virtualenv:

    .venv/bin/python forensics/replay.py

Outputs (default directory ``forensics/output``):

  * ``internal_<scenario>.json`` - full material including device serials,
    USB paths and vendor/product ids. Internal use only.
  * ``public_<scenario>.json``   - redacted material that names devices only by
    public codenames. Safe to attach to customer-facing tickets.
  * ``reconciliation.json``      - the cross-check ledger and pass/fail checks.

The process exits non-zero if any reconciliation check fails, so this can be
wired into a regression pipeline without a test framework.
"""

import argparse
import json
import os
import sys

# Make the repository root importable regardless of the current directory.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from forensics import u2f_forensics as fx


def _write_json(path, payload):
  with open(path, 'w', encoding='utf-8') as handle:
    json.dump(payload, handle, indent=2, sort_keys=True, ensure_ascii=False,
              default=fx.json_default)
    handle.write('\n')


def main(argv=None):
  parser = argparse.ArgumentParser(description=__doc__)
  parser.add_argument(
      '--output-dir', default=os.path.join(os.path.dirname(__file__),
                                           'output'),
      help='Directory for the internal/public JSON reports.')
  args = parser.parse_args(argv)
  os.makedirs(args.output_dir, exist_ok=True)

  replayed, checks = fx.run_all()

  print('Replaying %d scenarios against the real pyu2f entry point\n'
        % len(replayed))
  for item in replayed:
    internal = item['internal']
    print('%-24s outcome=%-18s selected=%s' % (
        item['name'], internal['business_outcome'],
        internal['selected_codename'] or '-'))
    internal_path = os.path.join(args.output_dir,
                                 'internal_%s.json' % item['name'])
    public_path = os.path.join(args.output_dir,
                               'public_%s.json' % item['name'])
    _write_json(internal_path, internal)
    _write_json(public_path, item['public'])

  reconciliation = {
      'all_passed': all(check['ok'] for check in checks),
      'checks': checks,
  }
  _write_json(os.path.join(args.output_dir, 'reconciliation.json'),
              reconciliation)

  print('\nReconciliation checks:')
  for check in checks:
    marker = 'PASS' if check['ok'] else 'FAIL'
    line = '  [%s] %s %s' % (marker, check['id'], check['description'])
    print(line)
    if check['detail']:
      print('         %s' % check['detail'])

  print('\nWrote internal/public reports to %s' % args.output_dir)
  return 0 if reconciliation['all_passed'] else 1


if __name__ == '__main__':
  sys.exit(main())
