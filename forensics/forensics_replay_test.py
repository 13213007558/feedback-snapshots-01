"""Forensic regression for a single pyu2f authentication.

Zero third-party dependencies: runs with the standard-library ``unittest``
runner (pytest / the standalone ``mock`` package are not installed in this
environment). Execute from the repository root:

    .venv/bin/python -m unittest forensics.forensics_replay_test -v

The scenarios, fake devices and reconciliation checks all live in
``u2f_forensics``; this module asserts the forensic invariants a support agent
relies on, including the guarantee that once a user cancels, the library never
initiates another device interaction.
"""

import json
import unittest

from forensics import u2f_forensics as fx


class ForensicReplayTest(unittest.TestCase):

  @classmethod
  def setUpClass(cls):
    super(ForensicReplayTest, cls).setUpClass()
    cls.replayed, cls.checks = fx.run_all()
    cls.by_name = {item['name']: item for item in cls.replayed}

  def _internal(self, name):
    return self.by_name[name]['internal']

  def _ledger(self, report, codename):
    return next(row for row in report['device_ledger']
                if row['codename'] == codename)

  def test_all_reconciliation_checks_pass(self):
    failed = [check['id'] for check in self.checks if not check['ok']]
    self.assertEqual(failed, [])

  def test_discovery_source_and_order_are_identical(self):
    fingerprints = set()
    for item in self.replayed:
      public = item['public']
      fingerprints.add((
          public['discovery_source'],
          tuple(entry['codename']
                for entry in public['discovery_enumeration']),
      ))
    self.assertEqual(len(fingerprints), 1)
    source, order = fingerprints.pop()
    self.assertEqual(source, fx.DISCOVERY_SOURCE)
    self.assertEqual(order, ('KEY-ALPHA', 'KEY-BRAVO'))

  def test_s1_version_failover_selects_second_device(self):
    report = self._internal('S1_version_failover')
    alpha = self._ledger(report, 'KEY-ALPHA')
    bravo = self._ledger(report, 'KEY-BRAVO')
    self.assertTrue(alpha['version_checked'])
    self.assertTrue(bravo['version_checked'])
    self.assertNotEqual(alpha['version_result'], 'U2F_V2')
    self.assertEqual(bravo['version_result'], 'U2F_V2')
    self.assertEqual(report['selected_codename'], 'KEY-BRAVO')
    self.assertEqual(alpha['auth_calls'], 0)
    self.assertGreaterEqual(bravo['auth_calls'], 1)
    self.assertEqual(report['business_outcome'], fx.OUTCOME_COMPLETED)

  def test_s2_user_cancel_has_distinct_ending(self):
    report = self._internal('S2_user_cancel')
    self.assertEqual(report['business_outcome'], fx.OUTCOME_USER_CANCELLED)
    self.assertEqual(report['exception_type'], 'UserCancelledError')
    self.assertIsNone(self.by_name['S2_user_cancel']['result']
                      ['sign_response'])

  def test_s2_no_interaction_after_user_cancel(self):
    result = self.by_name['S2_user_cancel']['result']
    recorder = result['recorder']
    cancel_seq = recorder.sequence_of('user_cancel')
    self.assertIsNotNone(cancel_seq)
    post_cancel = [
        event for event in result['events']
        if event['seq'] > cancel_seq and event['event'] in
        ('device_auth', 'device_prompt', 'device_wink', 'device_signature')
    ]
    self.assertEqual(post_cancel, [])
    # The prompt really happened, so this is a cancel rather than a no-device.
    alpha = self._ledger(self._internal('S2_user_cancel'), 'KEY-ALPHA')
    self.assertGreaterEqual(alpha['prompts'], 1)
    self.assertTrue(alpha['cancelled'])

  def test_s3_normal_control_completes_on_first_device(self):
    report = self._internal('S3_normal_control')
    self.assertEqual(report['selected_codename'], 'KEY-ALPHA')
    self.assertEqual(report['business_outcome'], fx.OUTCOME_COMPLETED)
    self.assertEqual(self._ledger(report, 'KEY-ALPHA')['version_result'],
                     'U2F_V2')
    self.assertIsNotNone(
        self.by_name['S3_normal_control']['result']['sign_response'])

  def test_s4_device_unavailable_ends_before_any_prompt(self):
    report = self._internal('S4_all_unavailable')
    self.assertEqual(report['business_outcome'],
                     fx.OUTCOME_DEVICE_UNAVAILABLE)
    self.assertEqual(report['exception_type'], 'NoDeviceFoundError')
    self.assertEqual(self._ledger(report, 'KEY-ALPHA')['auth_calls'], 0)
    self.assertEqual(self._ledger(report, 'KEY-BRAVO')['auth_calls'], 0)
    prompts = (self.by_name['S4_all_unavailable']['result']['recorder']
               .events_named('device_prompt'))
    self.assertEqual(prompts, [])

  def test_failure_endings_are_never_collapsed(self):
    self.assertNotEqual(
        self._internal('S2_user_cancel')['business_outcome'],
        self._internal('S4_all_unavailable')['business_outcome'])

  def test_public_reports_never_leak_internal_device_details(self):
    for item in self.replayed:
      serialized = json.dumps(item['public'], sort_keys=True)
      for token in fx.INTERNAL_ONLY_FIELDS:
        self.assertNotIn(token, serialized)
      # Internal-only raw values must not appear either.
      for row in item['internal']['device_ledger']:
        for field in fx.INTERNAL_ONLY_FIELDS:
          value = row['internal'][field]
          needle = str(value)
          self.assertNotIn(needle, serialized)
      self.assertEqual(item['public']['classification'], 'public')
      self.assertEqual(item['internal']['classification'], 'internal')

  def test_public_reports_keep_codename_call_trace(self):
    public = self.by_name['S1_version_failover']['public']
    ledger = {row['codename']: row for row in public['device_ledger']}
    self.assertTrue(ledger['KEY-ALPHA']['version_checked'])
    self.assertTrue(ledger['KEY-BRAVO']['version_checked'])
    self.assertEqual(public['selected_codename'], 'KEY-BRAVO')


if __name__ == '__main__':
  unittest.main()
