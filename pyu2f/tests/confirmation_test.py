# Copyright 2026 Google Inc. All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Local transport doubles and regression replay for confirmation handles.

The replay drives the real pyu2f stack (``u2f.U2FInterface`` ->
``hardware.SecurityKey`` -> ``apdu``) with in-memory transport doubles.
Two fictional registered devices are controlled:

* device D1's authentication read stays blocked until the user cancels the
  first confirmation; its success then arrives late and must only settle
  D1's own exit/close record;
* device D2 finishes normally inside the new, current confirmation and its
  material is the only handle-backed result handed to the application;
* one subsequent ordinary ``LocalAuthenticator.Authenticate`` call (the
  original synchronous API) completes a follow-up confirmation on D2.

``run_replay`` returns a JSON-serializable evidence report and writes it
to ``artifacts/cancellation-replay.json`` by default.
"""

import base64
import json
import struct
import sys
import tempfile
import threading
import time
import unittest
import uuid
from datetime import datetime, timezone
from pathlib import Path

from pyu2f import apdu
from pyu2f import errors
from pyu2f import hardware
from pyu2f import model
from pyu2f import u2f
from pyu2f.convenience import confirmation
from pyu2f.convenience import localauthenticator


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_EVIDENCE_PATH = REPO_ROOT / 'artifacts' / 'cancellation-replay.json'

APP_ID = 'test_app_id'
ORIGIN = 'test_origin'
CHALLENGE = b'asdfasdf'

# Real input/output vectors recorded from a successful signing flow (see
# localauthenticator_test.py).  Device D1's late result uses these exact
# bytes so the stale path carries a genuinely well-formed U2F response.
DEVICE1_KEY_HANDLE_ENCODED = (
    'iBbl9-VYt-XSdWeHVNX-gfQcXGzlrAQ7BcngVNUxWijIQQlnZEI'
    '4Vb0Bp2ydBCbIQu_5rNlKqPH6NK1TtnM7fA==')
DEVICE1_SIGNATURE_DATA_ENCODED = (
    'AQAAAI8wRQIhALlIPo6Hg8HwzELdYRIXnAnpsiHYCSXHex'
    'CS34eiS2ixAiBt3TRmKE1A9WyMjc3JGrGI7gSPg-QzDSNL'
    'aIj7JwcCTA==')
DEVICE1_CLIENT_DATA_ENCODED = (
    'eyJjaGFsbGVuZ2UiOiAiWVhOa1ptRnpaR1kiLCAib3JpZ2luI'
    'jogInRlc3Rfb3JpZ2luIiwgInR5cCI6ICJuYXZpZ2F0b3IuaW'
    'QuZ2V0QXNzZXJ0aW9uIn0=')

DEVICE2_KEY_HANDLE = b'fictional-device-2-key-handle-0002'


def b64encode(data):
  return base64.urlsafe_b64encode(data).decode()


def apdu_success(body):
  """Wraps an APDU response body with the success status words 90 00."""
  return bytes(body) + b'\x90\x00'


def der_integer(value):
  if value[0] & 0x80:
    value = b'\x00' + value
  return b'\x02' + bytes([len(value)]) + value


def der_signature(r_bytes, s_bytes):
  body = der_integer(r_bytes) + der_integer(s_bytes)
  return b'\x30' + bytes([len(body)]) + body


def auth_response_body(counter, signature):
  """Builds a U2F authentication response body (UP byte + counter + sig)."""
  return b'\x01' + struct.pack('>I', counter) + signature


def device2_auth_body(counter, seed):
  r_value = bytes((index * 3 + seed) & 0xff for index in range(32))
  s_value = bytes((index * 5 + seed + 11) & 0xff for index in range(32))
  return auth_response_body(counter, der_signature(r_value, s_value))


def transport_factory(transport):
  """Builds a U2FInterface over a transport double for one operation."""
  def factory(origin):
    return u2f.U2FInterface(hardware.SecurityKey(transport), origin=origin)
  return factory


def quiet_print(_message):
  return None


class ReadGate(object):
  """Coordinates a blocked device read and its later release."""

  def __init__(self, timeout=10.0):
    self.timeout = timeout
    self.read_started = threading.Event()
    self.release_event = threading.Event()
    self.released_at = None

  def wait_for_read(self):
    self.read_started.set()
    if not self.release_event.wait(self.timeout):
      raise RuntimeError('device read gate was not released within %.1fs'
                         % self.timeout)

  def release(self):
    self.released_at = time.perf_counter()
    self.release_event.set()


class GatedTransport(object):
  """In-memory U2F transport double at the APDU channel boundary.

  Implements the surface used by ``hardware.SecurityKey``
  (``SendMsgBytes``/``SendWink``/``SendBlink``/``SendPing``) plus an
  explicit ``close`` that records the device exit observation.  The
  authentication exchange can be held on a :class:`ReadGate` to model a
  device read that outlives a user cancellation.
  """

  def __init__(self, device_id, codename, auth_response=None, auth_error=None,
               gate=None, close_log=None, close_error=None):
    self.device_id = device_id
    self.codename = codename
    self.session_id = 'transport-' + uuid.uuid4().hex[:10]
    self.auth_response = auth_response
    self.auth_error = auth_error
    self.gate = gate
    self.close_log = close_log
    self.close_error = close_error
    self.confirmation_handle_id = None
    self.closed = False
    self.write_count = 0
    self.auth_read_count = 0
    self.wink_count = 0

  def SendMsgBytes(self, msg):
    msg = bytes(msg)
    self.write_count += 1
    ins = msg[1] if len(msg) > 1 else -1

    if ins == apdu.CMD_VERSION:
      return b'U2F_V2' + b'\x90\x00'

    if ins == apdu.CMD_AUTH:
      self.auth_read_count += 1
      if self.gate is not None:
        self.gate.wait_for_read()
      if self.auth_error is not None:
        raise self.auth_error
      return self.auth_response

    # Unknown / unsupported command: INS not supported.
    return b'\x6d\x00'

  def SendWink(self):
    self.wink_count += 1

  def SendBlink(self, length):
    return b''

  def SendPing(self, data):
    return data

  def close(self):
    if self.closed:
      return
    self.closed = True
    if self.close_log is not None:
      self.close_log.append({
          'device_id': self.device_id,
          'codename': self.codename,
          'session_id': self.session_id,
          'handle_id': self.confirmation_handle_id,
          'auth_read_count': self.auth_read_count,
          'wink_count': self.wink_count,
          'closed_at_perf': round(time.perf_counter(), 6),
      })
    if self.close_error is not None:
      raise self.close_error


class ApplicationRecorder(object):
  """The relying-party application: records every material actually handed over."""

  def __init__(self):
    self.handover = []
    self.logins = []
    self._seq = 0

  def _record(self, channel, material, handle_id, device_id, extra=None):
    self._seq += 1
    entry = {
        'seq': self._seq,
        'channel': channel,
        'handle_id': handle_id,
        'device_id': device_id,
        'material': dict(material),
    }
    if extra:
      entry.update(extra)
    self.handover.append(entry)
    self.logins.append({
        'seq': self._seq,
        'channel': channel,
        'handle_id': handle_id,
        'device_id': device_id,
        'keyHandle': material['keyHandle'],
        'applicationId': material['applicationId'],
    })
    return entry

  def receive_confirmation(self, material, handle):
    return self._record('confirmation-handle', material, handle.id,
                        getattr(handle, 'device_id', None))

  def receive_single_call(self, material, label, device_id):
    return self._record('single-call', material, None, device_id,
                        extra={'label': label})


class CheckList(object):
  def __init__(self):
    self.checks = []

  def check(self, name, condition, detail=None):
    self.checks.append({
        'name': name,
        'passed': bool(condition),
        'detail': detail,
    })
    return bool(condition)


def build_scenario_transports(close_log):
  """Creates the two fictional devices plus the follow-up D2 session."""
  device1_key = base64.urlsafe_b64decode(DEVICE1_KEY_HANDLE_ENCODED)
  device1_signature = base64.urlsafe_b64decode(
      DEVICE1_SIGNATURE_DATA_ENCODED)

  gate1 = ReadGate()
  transport1 = GatedTransport(
      'fictional-device-1', 'D1',
      auth_response=apdu_success(device1_signature),
      gate=gate1, close_log=close_log)
  transport2 = GatedTransport(
      'fictional-device-2', 'D2',
      auth_response=apdu_success(device2_auth_body(counter=2, seed=0x21)),
      close_log=close_log)
  transport3 = GatedTransport(
      'fictional-device-2', 'D2',
      auth_response=apdu_success(device2_auth_body(counter=3, seed=0x43)),
      close_log=close_log)
  return device1_key, gate1, transport1, transport2, transport3


def run_replay(evidence_path=None, write_evidence=True):
  """Runs the cancellation/restart/follow-up scenario and returns the report."""
  checks = CheckList()
  events = []

  def log(event_name, **details):
    events.append({'seq': len(events) + 1, 'event': event_name, **details})

  close_log = []
  app = ApplicationRecorder()
  coordinator = confirmation.ConfirmationCoordinator(
      delivery_sink=app.receive_confirmation)

  device1_key, gate1, transport1, transport2, transport3 = \
      build_scenario_transports(close_log)
  device2_key_b64 = b64encode(DEVICE2_KEY_HANDLE)
  device1_key_b64 = b64encode(device1_key)

  authenticator = localauthenticator.LocalAuthenticator(
      ORIGIN,
      device_factory=transport_factory(transport3),
      coordinator=coordinator)
  challenge1 = [{'key': model.RegisteredKey(device1_key),
                 'challenge': CHALLENGE}]
  challenge2 = [{'key': model.RegisteredKey(DEVICE2_KEY_HANDLE),
                 'challenge': CHALLENGE}]

  # --- Phase 1: first confirmation starts on fictional device D1 and its
  # authentication read blocks inside the transport double.
  handle1 = authenticator.StartConfirmation(
      APP_ID, challenge1, print_callback=quiet_print,
      device_factory=transport_factory(transport1))
  if not gate1.read_started.wait(10):
    raise RuntimeError('device D1 authentication read never started')
  log('first_confirmation_started', handle_id=handle1.id,
      device_id='fictional-device-1')
  checks.check('device1_read_in_flight_before_cancel',
               not gate1.release_event.is_set())

  # --- Phase 2: the user cancels while D1's read is still outstanding.
  transitioned = handle1.cancel(
      reason='user_cancelled_then_restart_on_registered_device_2')
  log('user_cancelled_first_confirmation', handle_id=handle1.id,
      cancel_event_set=handle1.cancelled, transitioned=transitioned)
  checks.check(
      'cancel_request_takes_effect_before_device1_read_returns',
      handle1.cancelled and transitioned
      and not gate1.release_event.is_set())

  # --- Phase 3: the new confirmation on D2 runs normally and is current.
  handle2 = authenticator.StartConfirmation(
      APP_ID, challenge2, print_callback=quiet_print,
      device_factory=transport_factory(transport2))
  material2 = handle2.wait(timeout=15)
  log('second_confirmation_accepted', handle_id=handle2.id,
      device_id=handle2.device_id, key_handle=material2['keyHandle'])
  checks.check('second_handle_state_accepted',
               handle2.state == confirmation.STATE_ACCEPTED)
  checks.check(
      'only_current_device2_material_reaches_app_during_overlap',
      [entry['material']['keyHandle'] for entry in app.handover]
      == [device2_key_b64])
  checks.check(
      'app_delivery_record_identifies_current_handle_and_device',
      app.handover[0]['handle_id'] == handle2.id
      and app.handover[0]['device_id'] == 'fictional-device-2')
  checks.check('delivered_material_has_all_app_fields',
               all(field in material2 for field in
                   ('clientData', 'signatureData', 'applicationId', 'keyHandle'))
               and material2['applicationId'] == APP_ID)

  # --- Phase 4: D1's late success finally returns; it must only settle its
  # own exit record and close D1.
  gate1.release()
  if not handle1.join(timeout=15):
    raise RuntimeError('handle 1 worker did not settle after the late read')
  log('late_device1_result_settled', handle_id=handle1.id,
      state=handle1.state, outcome=handle1.outcome,
      late_key_handle=(handle1.late_result or {}).get('keyHandle'))
  checks.check(
      'old_handle_never_accepted_and_holds_no_result',
      handle1.state in (confirmation.STATE_CANCELLED, confirmation.STATE_STALE)
      and handle1.result is None)
  checks.check(
      'old_late_result_fingerprint_is_device1_but_suppressed',
      handle1.late_result is not None
      and handle1.late_result.get('keyHandle') == device1_key_b64)
  checks.check(
      'old_device1_late_material_never_handed_to_app',
      all(entry['material']['keyHandle'] != device1_key_b64
          for entry in app.handover))
  confirmation_deliveries = [
      entry for entry in app.handover
      if entry['channel'] == 'confirmation-handle']
  checks.check('exactly_one_handle_backed_delivery',
               len(confirmation_deliveries) == 1)

  # --- Phase 5: one subsequent ordinary confirmation via the original
  # synchronous Authenticate API (fresh D2 transport session).
  material3 = authenticator.Authenticate(
      APP_ID, challenge2, print_callback=quiet_print)
  app.receive_single_call(
      material3, label='followup-normal-confirmation',
      device_id='fictional-device-2')
  log('followup_single_call_completed', key_handle=material3['keyHandle'],
      signature_matches_current=material3['signatureData']
      == material2['signatureData'])
  checks.check('followup_uses_original_single_call_api',
               material3['keyHandle'] == device2_key_b64)
  checks.check('followup_signature_is_a_distinct_new_confirmation',
               material3['signatureData'] != material2['signatureData'])
  checks.check('followup_client_data_matches_same_login_challenge',
               material3['clientData'] == material2['clientData'])

  # --- Reconcile per-request exit records and device close observations.
  records = coordinator.export_exit_records()
  record1 = next(record for record in records
                 if record['handle_id'] == handle1.id)
  record2 = next(record for record in records
                 if record['handle_id'] == handle2.id)
  record_followup = [record for record in records
                     if record['mode'] == 'single_call'][-1]

  checks.check(
      'device1_exit_record_is_its_own_suppressed_exit_and_closed',
      record1['device_id'] == 'fictional-device-1'
      and record1['closed'] is True
      and record1['outcome'] in (
          confirmation.OUTCOME_CANCELLED_LATE_SUPPRESSED,
          confirmation.OUTCOME_SUPERSEDED_LATE_SUPPRESSED)
      and record1['cancel_reason'] is not None
      and not record1['close_errors'])
  checks.check(
      'device2_handle_exit_record_delivered_and_closed',
      record2['device_id'] == 'fictional-device-2'
      and record2['outcome'] == confirmation.OUTCOME_DELIVERED
      and record2['closed'] is True and not record2['close_errors'])
  checks.check(
      'followup_single_call_has_own_returned_exit_record',
      record_followup['device_id'] == 'fictional-device-2'
      and record_followup['outcome'] == confirmation.OUTCOME_RETURNED
      and record_followup['closed'] is True
      and record_followup['handle_id'] is None)

  closes_d1 = [close for close in close_log
               if close['device_id'] == 'fictional-device-1']
  closes_d2 = [close for close in close_log
               if close['device_id'] == 'fictional-device-2']
  checks.check(
      'device1_closed_exactly_once_and_tagged_with_its_request',
      len(closes_d1) == 1 and closes_d1[0]['handle_id'] == handle1.id)
  checks.check(
      'device2_closed_once_per_operation_with_distinct_sessions',
      len(closes_d2) == 2
      and {close['handle_id'] for close in closes_d2} == {handle2.id, None}
      and len({close['session_id'] for close in closes_d2}) == 2)
  checks.check(
      'old_cancellation_and_exit_did_not_detach_current_handle',
      coordinator.current_handle is handle2)
  checks.check(
      'login_completions_are_current_confirmation_and_followup_only',
      [login['keyHandle'] for login in app.logins] == [
          device2_key_b64, device2_key_b64]
      and all(login['keyHandle'] != device1_key_b64
              for login in app.logins))

  all_passed = all(check['passed'] for check in checks.checks)
  report = {
      'status': 'passed' if all_passed else 'failed',
      'scenario': 'u2f-cancelled-confirmation-ownership',
      'generated_at_utc': datetime.now(timezone.utc).isoformat(),
      'python_version': sys.version.split()[0],
      'app_id': APP_ID,
      'origin': ORIGIN,
      'sequence_events': events,
      'delivered_to_app': app.handover,
      'login_completions': app.logins,
      'device_close_observations': close_log,
      'exit_records': records,
      'checks': checks.checks,
      'summary': {
          'delivered_material_count': len(app.handover),
          'confirmation_handle_deliveries': len(confirmation_deliveries),
          'login_completion_count': len(app.logins),
          'device_close_count': len(close_log),
          'exit_record_count': len(records),
          'checks_passed': sum(1 for check in checks.checks if check['passed']),
          'checks_total': len(checks.checks),
      },
  }

  evidence = None
  if write_evidence:
    evidence = Path(evidence_path) if evidence_path else DEFAULT_EVIDENCE_PATH
    evidence.parent.mkdir(parents=True, exist_ok=True)
    evidence.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + '\n',
        encoding='utf-8')
    report['evidence_path'] = str(evidence)
  return report


def print_report(report):
  """Prints a compact reconciliation report for the replay."""
  print('=== pyu2f U2F cancellation/restart ownership replay ===')
  print('status: %s (%s/%s checks passed)' % (
      report['status'], report['summary']['checks_passed'],
      report['summary']['checks_total']))
  print('-- sequence --')
  for event in report['sequence_events']:
    details = {key: value for key, value in event.items()
               if key not in ('seq', 'event')}
    print('  %02d %s %s' % (event['seq'], event['event'], details))
  print('-- material actually handed to the application --')
  for entry in report['delivered_to_app']:
    material = entry['material']
    print('  #%s [%s] handle=%s device=%s keyHandle=%s' % (
        entry['seq'], entry['channel'], entry['handle_id'],
        entry['device_id'], material['keyHandle'][:24]))
  print('-- device close observations --')
  for close in report['device_close_observations']:
    print('  %s (%s) session=%s handle=%s reads=%s' % (
        close['device_id'], close['codename'], close['session_id'],
        close['handle_id'], close['auth_read_count']))
  print('-- per-request exit records --')
  for record in report['exit_records']:
    print('  mode=%s outcome=%s handle=%s device=%s closed=%s errors=%s' % (
        record['mode'], record['outcome'], record['handle_id'],
        record['device_id'], record['closed'],
        len(record['close_errors'])))
  print('-- assertions --')
  for check in report['checks']:
    print('  [%s] %s' % ('PASS' if check['passed'] else 'FAIL',
                         check['name']))
  if report.get('evidence_path'):
    print('evidence written to: %s' % report['evidence_path'])


class ConfirmationReplayTest(unittest.TestCase):
  """The full two-device overlap scenario must reconcile completely."""

  def test_full_scenario_writes_passing_evidence(self):
    evidence_path = Path(tempfile.gettempdir()) / \
        'pyu2f-confirmation-replay-evidence.json'
    report = run_replay(evidence_path=str(evidence_path))
    failures = [check for check in report['checks'] if not check['passed']]
    self.assertEqual(report['status'], 'passed',
                     msg=json.dumps(failures, ensure_ascii=False, indent=2))
    self.assertTrue(evidence_path.exists())


class RecordedVectorStackTest(unittest.TestCase):
  """The transport doubles must speak the real APDU stack and legacy API."""

  def test_recorded_success_vector_roundtrips_and_closes(self):
    device1_key = base64.urlsafe_b64decode(DEVICE1_KEY_HANDLE_ENCODED)
    device1_signature = base64.urlsafe_b64decode(
        DEVICE1_SIGNATURE_DATA_ENCODED)
    transport = GatedTransport(
        'vector-device', 'V', auth_response=apdu_success(device1_signature))
    authenticator = localauthenticator.LocalAuthenticator(
        ORIGIN, device_factory=transport_factory(transport))
    challenge_data = [{'key': model.RegisteredKey(device1_key),
                       'challenge': CHALLENGE}]

    material = authenticator.Authenticate(
        APP_ID, challenge_data, print_callback=quiet_print)

    self.assertEqual(material['clientData'], DEVICE1_CLIENT_DATA_ENCODED)
    self.assertEqual(material['signatureData'],
                     DEVICE1_SIGNATURE_DATA_ENCODED)
    self.assertEqual(material['keyHandle'], DEVICE1_KEY_HANDLE_ENCODED)
    self.assertEqual(material['applicationId'], APP_ID)
    self.assertTrue(transport.closed)
    records = authenticator.coordinator.export_exit_records()
    self.assertEqual(len(records), 1)
    self.assertEqual(records[0]['mode'], 'single_call')
    self.assertEqual(records[0]['outcome'],
                     confirmation.OUTCOME_RETURNED)
    self.assertTrue(records[0]['closed'])


class StaleDeviceFaultIsolationTest(unittest.TestCase):
  """Old device read/close errors after cancel must not revoke the new login."""

  def test_old_read_error_and_close_error_are_isolated(self):
    close_log = []
    app = ApplicationRecorder()
    coordinator = confirmation.ConfirmationCoordinator(
        delivery_sink=app.receive_confirmation)
    authenticator = localauthenticator.LocalAuthenticator(
        ORIGIN, coordinator=coordinator)

    gate1 = ReadGate()
    late_read_error = errors.HidError('device-1 late read failed')
    transport1 = GatedTransport(
        'fictional-device-1', 'D1',
        auth_error=late_read_error, gate=gate1, close_log=close_log,
        close_error=OSError('device-1 close failed'))
    transport2 = GatedTransport(
        'fictional-device-2', 'D2',
        auth_response=apdu_success(device2_auth_body(counter=9, seed=0x55)),
        close_log=close_log)
    transport3 = GatedTransport(
        'fictional-device-2', 'D2',
        auth_response=apdu_success(device2_auth_body(counter=10, seed=0x66)),
        close_log=close_log)
    authenticator._device_factory = transport_factory(transport3)

    challenge1 = [{'key': model.RegisteredKey(
        base64.urlsafe_b64decode(DEVICE1_KEY_HANDLE_ENCODED)),
        'challenge': CHALLENGE}]
    challenge2 = [{'key': model.RegisteredKey(DEVICE2_KEY_HANDLE),
                   'challenge': CHALLENGE}]
    device2_key_b64 = b64encode(DEVICE2_KEY_HANDLE)

    handle1 = authenticator.StartConfirmation(
        APP_ID, challenge1, print_callback=quiet_print,
        device_factory=transport_factory(transport1))
    self.assertTrue(gate1.read_started.wait(10))
    handle1.cancel(reason='user_cancelled')

    handle2 = authenticator.StartConfirmation(
        APP_ID, challenge2, print_callback=quiet_print,
        device_factory=transport_factory(transport2))
    material2 = handle2.wait(timeout=15)
    self.assertEqual(material2['keyHandle'], device2_key_b64)

    # The old device now fails its late read and its close also raises.
    gate1.release()
    self.assertTrue(handle1.join(timeout=15))
    # The user's cancellation remains the handle's terminal state; the late
    # read fault is captured as this handle's own error, not escalated.
    self.assertEqual(handle1.state, confirmation.STATE_CANCELLED)
    self.assertIs(handle1.error, late_read_error)

    record1 = next(record for record in coordinator.export_exit_records()
                   if record['handle_id'] == handle1.id)
    self.assertEqual(record1['outcome'], confirmation.OUTCOME_FAILED)
    self.assertIn('HidError', record1['error'])
    self.assertTrue(record1['close_errors'])
    self.assertIn('OSError', record1['close_errors'][0]['error'])

    # The current confirmation and its delivered material survive both faults.
    self.assertEqual(handle2.state, confirmation.STATE_ACCEPTED)
    self.assertEqual([entry['material']['keyHandle'] for entry in app.handover],
                     [device2_key_b64])
    self.assertIs(coordinator.current_handle, handle2)

    # A later ordinary confirmation still completes normally.
    material3 = authenticator.Authenticate(
        APP_ID, challenge2, print_callback=quiet_print)
    app.receive_single_call(material3, label='after-old-device-faults',
                            device_id='fictional-device-2')
    self.assertEqual(material3['keyHandle'], device2_key_b64)
    self.assertEqual([login['keyHandle'] for login in app.logins],
                     [device2_key_b64, device2_key_b64])


class CoordinatorOwnershipTest(unittest.TestCase):

  def test_only_current_handle_is_adopted_and_sink_called_once(self):
    coordinator = confirmation.ConfirmationCoordinator()
    delivered = []
    coordinator.delivery_sink = lambda material, handle: delivered.append(
        (material['keyHandle'], handle.id))

    handle1 = confirmation.ConfirmationHandle(coordinator=coordinator)
    coordinator.begin(handle1)
    handle2 = confirmation.ConfirmationHandle(coordinator=coordinator)
    coordinator.begin(handle2)

    self.assertFalse(coordinator.adopt(handle1, {'keyHandle': 'K1'}))
    self.assertEqual(handle1.state, confirmation.STATE_STALE)
    self.assertTrue(coordinator.adopt(handle2, {'keyHandle': 'K2'}))
    self.assertEqual(handle2.state, confirmation.STATE_ACCEPTED)
    self.assertEqual(delivered, [('K2', handle2.id)])

  def test_cancel_detaches_only_when_handle_is_current(self):
    coordinator = confirmation.ConfirmationCoordinator()
    handle1 = confirmation.ConfirmationHandle(coordinator=coordinator)
    coordinator.begin(handle1)
    self.assertTrue(handle1.cancel())
    self.assertIsNone(coordinator.current_handle)

    handle_a = confirmation.ConfirmationHandle(coordinator=coordinator)
    handle_b = confirmation.ConfirmationHandle(coordinator=coordinator)
    coordinator.begin(handle_a)
    coordinator.begin(handle_b)
    handle_a.cancel()
    self.assertIs(coordinator.current_handle, handle_b)
    self.assertTrue(handle_b.cancelled is False)


class U2FCancelCheckpointTest(unittest.TestCase):

  def test_should_cancel_raises_at_poll_checkpoint(self):
    class TupKey(object):
      def CmdVersion(self):
        return b'U2F_V2'

      def CmdAuthenticate(self, *args, **kwargs):
        raise errors.TUPRequiredError()

      def CmdWink(self):
        pass

    interface = u2f.U2FInterface(TupKey(), origin='test_origin')
    with self.assertRaises(errors.ConfirmationCancelledError):
      interface.Authenticate(
          APP_ID, CHALLENGE, [model.RegisteredKey(b'key-handle')],
          should_cancel=lambda: True)


if __name__ == '__main__':
  if len(sys.argv) > 1 and sys.argv[1] == 'replay':
    report = run_replay()
    print_report(report)
    raise SystemExit(0 if report['status'] == 'passed' else 1)
  unittest.main(verbosity=2)
