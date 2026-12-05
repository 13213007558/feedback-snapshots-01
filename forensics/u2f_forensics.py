"""Locally replayable forensics harness for a single pyu2f authentication.

This module drives the *real* pyu2f selection / version / authentication code
paths (``hidtransport.DiscoverLocalHIDU2FDevices`` is replaced by a scripted
fake; everything in ``hardware.SecurityKey`` and ``u2f.U2FInterface`` runs
unmodified) against two fictional security keys that present the same
discovery list in every scenario.

It answers the three questions a support agent has to explain:

  1. Which discovery source produced the device list?
  2. Which device actually performed the U2F version check (and which one was
     selected after a failed query)?
  3. Did the user finish the touch interaction, cancel it, or was no usable
     device available at all?

Two *distinct* endings are modeled on purpose, so support never conflates
them:

  * ``DEVICE_UNAVAILABLE`` - discovery returned devices but none passed the
    version query, so pyu2f raised ``NoDeviceFoundError`` before any prompt.
  * ``USER_CANCELLED``     - the device was selected and prompted, then the
    user explicitly aborted; no further device interaction is allowed after
    the abort.

A normal completion scenario is kept as the control.

Device details (serial, USB path, vendor/product ids, internal label) live in
the INTERNAL report only. The public report references devices solely by their
stable public codenames (``KEY-ALPHA`` / ``KEY-BRAVO``); see
``build_public_report`` and the leak test in ``forensics_replay_test.py``.

The module only depends on the Python standard library, so the replay works
with the repository's existing virtualenv (no pytest / mock install needed).
"""

import json
from unittest import mock

from pyu2f import apdu
from pyu2f import errors
from pyu2f import hidtransport
from pyu2f import model
from pyu2f import u2f

# Public, non-sensitive discovery source label. Real hosts discover U2F HID
# devices through the OS HID enumerator filtered by the FIDO usage page.
DISCOVERY_SOURCE = 'os-hid-enumeration(usage_page=0xf1d0,usage=0x01)'

# Business-outcome codes surfaced to support tooling. These are stable strings
# on purpose; do not reuse one code for the two failure endings.
OUTCOME_COMPLETED = 'COMPLETED'
OUTCOME_USER_CANCELLED = 'USER_CANCELLED'
OUTCOME_DEVICE_UNAVAILABLE = 'DEVICE_UNAVAILABLE'

# Fields that may only appear in the internal material. The public report is
# rejected (and the redaction test fails) if any of these strings leak.
INTERNAL_ONLY_FIELDS = (
    'internal_label',
    'serial',
    'usb_path',
    'vendor_id',
    'product_id',
)


def json_default(value):
  """JSON encoder for the byte strings produced by the U2F stack."""
  if isinstance(value, (bytes, bytearray)):
    return {'__bytes__': bytes(value).hex()}
  raise TypeError('Cannot serialize %r' % type(value))


class UserCancelledError(Exception):
  """Raised by the scripted device when the user aborts the touch prompt.

  pyu2f itself only knows how to keep polling on ``TUPRequiredError`` until its
  30-attempt budget is exhausted and it reports ``U2FError(TIMEOUT)``; it has
  no native "user said no" signal. A real host that offers a cancel button
  aborts the in-flight request instead of polling again. Modeling that abort
  as a dedicated exception keeps the user-cancel ending distinct from both a
  timeout and a device-availability failure, and lets us assert that nothing
  talks to the device after the abort.
  """


class ForensicRecorder(object):
  """Ordered, append-only ledger shared by every scripted device."""

  def __init__(self):
    self._seq = 0
    self.events = []

  def reset(self):
    self._seq = 0
    self.events = []

  def record(self, kind, **detail):
    event = {'seq': self._seq, 'event': kind}
    event.update(detail)
    self._seq += 1
    self.events.append(event)
    return event

  def events_named(self, name):
    return [event for event in self.events if event['event'] == name]

  def sequence_of(self, name):
    matches = self.events_named(name)
    return matches[0]['seq'] if matches else None


class FakeDevice(object):
  """A fictional U2F key with scripted version/auth behavior.

  ``version_mode``:
    * ``'ok'``    -> CmdVersion answers ``U2F_V2`` (passes the check).
    * ``'wrong'`` -> CmdVersion answers a different protocol string, which the
                     real ``U2FInterface`` rejects with
                     ``UnsupportedVersionException``.
  """

  def __init__(self, codename, internal, version_mode, auth_script,
               cancel_after_prompts, recorder):
    self.codename = codename
    self.internal = internal
    self.version_mode = version_mode
    self.auth_script = list(auth_script)
    self.cancel_after_prompts = cancel_after_prompts
    self.recorder = recorder
    self.version_checked = False
    self.version_result = None
    self.version_calls = 0
    self.auth_calls = 0
    self.prompt_count = 0
    self.cancelled = False

  def open_transport(self):
    return FakeSecurityKeyTransport(self, self.recorder)


class FakeSecurityKeyTransport(object):
  """Duck-typed replacement for ``hidtransport.UsbHidTransport``.

  Only the surface used by ``hardware.SecurityKey`` / ``u2f.U2FInterface`` is
  implemented. APDU bytes are parsed with the real ``apdu.CommandApdu`` shape
  so command classification is not faked.
  """

  SW_SUCCESS = (0x90, 0x00)

  def __init__(self, device, recorder):
    self.device = device
    self.recorder = recorder

  def SendMsgBytes(self, raw_apdu):
    command = raw_apdu[1]
    if command == apdu.CMD_VERSION:
      return self._handle_version()
    if command == apdu.CMD_AUTH:
      return self._handle_authenticate(raw_apdu)
    raise errors.InvalidCommandError('Unexpected APDU command: %d' % command)

  def _handle_version(self):
    self.device.version_calls += 1
    self.device.version_checked = True
    if self.device.version_mode == 'ok':
      self.device.version_result = b'U2F_V2'
      self.recorder.record(
          'device_version', codename=self.device.codename,
          result='ok', response=b'U2F_V2')
      return b'U2F_V2' + bytes(self.SW_SUCCESS)
    self.device.version_result = b'U2F_V3-DRAFT'
    self.recorder.record(
        'device_version', codename=self.device.codename,
        result='unsupported', response=b'U2F_V3-DRAFT')
    return b'U2F_V3-DRAFT' + bytes(self.SW_SUCCESS)

  def _handle_authenticate(self, raw_apdu):
    self.device.auth_calls += 1
    # p1 == 0x07 means check-only; p1 == 0x03 means a real signing request.
    check_only = (raw_apdu[2] == 0x07)
    self.recorder.record(
        'device_auth', codename=self.device.codename,
        check_only=check_only, attempt=self.device.auth_calls)

    if check_only:
      # Registered key handle does not belong to this fictional key.
      return bytes([0x6A, 0x80])

    # Explicit user abort takes precedence over further polling.
    if (self.device.cancel_after_prompts is not None and
        self.device.prompt_count >= self.device.cancel_after_prompts):
      self.device.cancelled = True
      self.recorder.record(
          'user_cancel', codename=self.device.codename,
          after_prompts=self.device.prompt_count)
      raise UserCancelledError(
          'User aborted the touch prompt on %s' % self.device.codename)

    step = self.device.auth_script[min(self.device.auth_calls - 1,
                                       len(self.device.auth_script) - 1)]
    if step == 'tup':
      self.device.prompt_count += 1
      self.recorder.record(
          'device_prompt', codename=self.device.codename,
          prompt_index=self.device.prompt_count)
      # SW_CONDITIONS_NOT_SATISFIED -> TUPRequiredError in the real stack.
      return bytes([0x69, 0x85])
    # Successful signature; body is arbitrary but must be non-empty.
    self.recorder.record(
        'device_signature', codename=self.device.codename,
        attempt=self.device.auth_calls)
    return b'SIGNATURE-' + self.device.codename.encode() + bytes(
        self.SW_SUCCESS)

  def SendWink(self):
    self.recorder.record(
        'device_wink', codename=self.device.codename,
        prompt_index=self.device.prompt_count + 1)

  def SendPing(self, data):
    return data

  def SendBlink(self, time):
    self.recorder.record('device_blink', codename=self.device.codename)


def build_inventory(spec):
  """Return the two fictional devices in a fixed, identical discovery order."""
  alpha_internal = {
      'internal_label': 'rev-luna-alpha (engineering sample)',
      'serial': 'SN-ALPHA-7Q4K-001',
      'usb_path': 'IOService:/AppleACPI/RP01@0/USB2@1/AlphaKey@1/IOHIDDevice',
      'vendor_id': 0xF1D0,
      'product_id': 0x0101,
  }
  bravo_internal = {
      'internal_label': 'rev-luna-bravo (pilot batch)',
      'serial': 'SN-BRAVO-2W8Z-042',
      'usb_path': 'IOService:/AppleACPI/RP03@0/USB3@2/BravoKey@1/IOHIDDevice',
      'vendor_id': 0xF1D0,
      'product_id': 0x0102,
  }
  recorder = ForensicRecorder()
  alpha = FakeDevice(
      'KEY-ALPHA', alpha_internal, spec['alpha_version'],
      spec['alpha_auth'], spec['alpha_cancel'], recorder)
  bravo = FakeDevice(
      'KEY-BRAVO', bravo_internal, spec['bravo_version'],
      spec['bravo_auth'], spec['bravo_cancel'], recorder)
  # Order is intentionally identical for every scenario.
  return [alpha, bravo], recorder


def make_fake_discovery(devices, recorder):
  """Build the replacement for DiscoverLocalHIDU2FDevices."""

  def fake_discovery(selector=hidtransport.HidUsageSelector):
    enumeration = []
    selected_transports = []
    for index, device in enumerate(devices):
      descriptor = {
          'path': device.internal['usb_path'],
          'vendor_id': device.internal['vendor_id'],
          'product_id': device.internal['product_id'],
          'usage_page': 0xF1D0,
          'usage': 0x01,
      }
      selected = bool(selector(descriptor))
      enumeration.append({
          'order': index,
          'codename': device.codename,
          'internal': dict(device.internal),
          'selector_matched': selected,
      })
      if selected:
        selected_transports.append(device.open_transport())
    # Emit before yielding: the real caller abandons the generator as soon as a
    # device opens, so anything after a yield could be skipped.
    recorder.record('discovery', source=DISCOVERY_SOURCE,
                    enumeration=enumeration)
    for transport in selected_transports:
      yield transport

  return fake_discovery


SCENARIO_SPECS = {
    # Version query on the first key fails; pyu2f must skip it and select the
    # second key, which then completes normally.
    'S1_version_failover': {
        'title': 'Version query fails on first device, second one completes',
        'alpha_version': 'wrong',
        'alpha_auth': ['tup'],
        'alpha_cancel': None,
        'bravo_version': 'ok',
        'bravo_auth': ['tup', 'sign'],
        'bravo_cancel': None,
        'expected_outcome': OUTCOME_COMPLETED,
        'expected_selected': 'KEY-BRAVO',
    },
    # Device selected and prompts for touch, then the user explicitly cancels.
    'S2_user_cancel': {
        'title': 'Prompt shown, user cancels and never completes',
        'alpha_version': 'ok',
        'alpha_auth': ['tup', 'tup'],
        'alpha_cancel': 1,
        'bravo_version': 'ok',
        'bravo_auth': ['tup', 'sign'],
        'bravo_cancel': None,
        'expected_outcome': OUTCOME_USER_CANCELLED,
        'expected_selected': 'KEY-ALPHA',
    },
    # Straightforward success control case.
    'S3_normal_control': {
        'title': 'Normal completion control case',
        'alpha_version': 'ok',
        'alpha_auth': ['tup', 'sign'],
        'alpha_cancel': None,
        'bravo_version': 'ok',
        'bravo_auth': ['tup', 'sign'],
        'bravo_cancel': None,
        'expected_outcome': OUTCOME_COMPLETED,
        'expected_selected': 'KEY-ALPHA',
    },
    # Discovery finds both keys but neither passes the version query.
    'S4_all_unavailable': {
        'title': 'Both devices fail the version check, no usable device',
        'alpha_version': 'wrong',
        'alpha_auth': ['tup'],
        'alpha_cancel': None,
        'bravo_version': 'wrong',
        'bravo_auth': ['tup'],
        'bravo_cancel': None,
        'expected_outcome': OUTCOME_DEVICE_UNAVAILABLE,
        'expected_selected': None,
    },
}

REGISTERED_KEY = model.RegisteredKey(bytearray(range(1, 65)))
APP_ID = 'https://support.example.invalid'
CHALLENGE = bytearray(b'forensic-challenge-payload-0001')


def run_scenario(name, spec):
  """Replay one scenario through the real pyu2f entry point."""
  devices, recorder = build_inventory(spec)
  device_by_codename = {device.codename: device for device in devices}

  outcome = None
  exception_type = None
  exception_message = None
  sign_response = None
  selected_codename = None

  with mock.patch.object(
      hidtransport, 'DiscoverLocalHIDU2FDevices',
      side_effect=make_fake_discovery(devices, recorder)), \
       mock.patch.object(u2f.time, 'sleep'):
    try:
      interface = u2f.GetLocalU2FInterface(origin='forensic-host')
      transport = interface.security_key.transport
      selected_codename = transport.device.codename
      result = interface.Authenticate(APP_ID, CHALLENGE, [REGISTERED_KEY])
      outcome = OUTCOME_COMPLETED
      sign_response = {
          'key_handle': result.key_handle,
          'signature_data': result.signature_data,
          'client_data_json': result.client_data.GetJson(),
      }
    except errors.NoDeviceFoundError as exc:
      outcome = OUTCOME_DEVICE_UNAVAILABLE
      exception_type = type(exc).__name__
      exception_message = str(exc)
    except UserCancelledError as exc:
      outcome = OUTCOME_USER_CANCELLED
      exception_type = type(exc).__name__
      exception_message = str(exc)

  return {
      'scenario': name,
      'title': spec['title'],
      'outcome': outcome,
      'exception_type': exception_type,
      'exception_message': exception_message,
      'selected_codename': selected_codename,
      'sign_response': sign_response,
      'events': recorder.events,
      'devices': device_by_codename,
      'recorder': recorder,
  }


def _device_ledger(device):
  """Per-device reconciliation row (internal material)."""
  return {
      'codename': device.codename,
      'internal': dict(device.internal),
      'version_mode': device.version_mode,
      'version_checked': device.version_checked,
      'version_calls': device.version_calls,
      'version_result': (
          device.version_result.decode()
          if isinstance(device.version_result, bytes)
          else device.version_result),
      'auth_calls': device.auth_calls,
      'prompts': device.prompt_count,
      'cancelled': device.cancelled,
  }


def build_internal_report(result, spec):
  """Full report. Contains internal device details - do not ship externally."""
  discovery_event = result['recorder'].events_named('discovery')[0]
  return {
      'classification': 'internal',
      'scenario': result['scenario'],
      'title': result['title'],
      'discovery_source': discovery_event['source'],
      'discovery_enumeration': discovery_event['enumeration'],
      'selected_codename': result['selected_codename'],
      'business_outcome': result['outcome'],
      'exception_type': result['exception_type'],
      'exception_message': result['exception_message'],
      'device_ledger': [
          _device_ledger(result['devices']['KEY-ALPHA']),
          _device_ledger(result['devices']['KEY-BRAVO']),
      ],
      'sign_response': result['sign_response'],
      'event_log': result['events'],
  }


def build_public_report(internal_report):
  """Redacted view. Devices are referenced only by public codenames."""
  public_ledger = []
  for row in internal_report['device_ledger']:
    public_ledger.append({
        'codename': row['codename'],
        'version_checked': row['version_checked'],
        'version_calls': row['version_calls'],
        'version_result': row['version_result'],
        'auth_calls': row['auth_calls'],
        'prompts': row['prompts'],
        'cancelled': row['cancelled'],
    })
  public_enumeration = [
      {'order': item['order'], 'codename': item['codename'],
       'selector_matched': item['selector_matched']}
      for item in internal_report['discovery_enumeration']
  ]
  return {
      'classification': 'public',
      'scenario': internal_report['scenario'],
      'title': internal_report['title'],
      'discovery_source': internal_report['discovery_source'],
      'discovery_enumeration': public_enumeration,
      'selected_codename': internal_report['selected_codename'],
      'business_outcome': internal_report['business_outcome'],
      'exception_type': internal_report['exception_type'],
      'device_ledger': public_ledger,
  }


def public_report_leaks(public_report):
  """Return internal-only strings found in the serialized public report."""
  serialized = json.dumps(public_report, sort_keys=True)
  return [token for token in INTERNAL_ONLY_FIELDS if token in serialized]


def run_all():
  """Replay every scenario and build the internal/public report pair."""
  replayed = []
  for name, spec in SCENARIO_SPECS.items():
    result = run_scenario(name, spec)
    internal = build_internal_report(result, spec)
    public = build_public_report(internal)
    replayed.append({
        'name': name,
        'spec': spec,
        'result': result,
        'internal': internal,
        'public': public,
    })
  checks = build_checks(replayed)
  return replayed, checks


def _check(check_id, description, ok, detail=''):
  return {'id': check_id, 'description': description, 'ok': bool(ok),
          'detail': detail}


def build_checks(replayed):
  """Cross-check real device calls, public codenames and business outcomes."""
  by_name = {item['name']: item for item in replayed}
  checks = []

  # 1. Every scenario sees the same discovery source / ordered codenames.
  enumerations = []
  for item in replayed:
    public = item['public']
    codes = [entry['codename']
             for entry in public['discovery_enumeration']]
    enumerations.append((public['discovery_source'], tuple(codes)))
  checks.append(_check(
      'C1_identical_discovery',
      'All scenarios share one discovery source and the same ordered device '
      'list (KEY-ALPHA then KEY-BRAVO)',
      len(set(enumerations)) == 1,
      detail=str(enumerations[0])))

  s1 = by_name['S1_version_failover']['internal']
  s2 = by_name['S2_user_cancel']['internal']
  s3 = by_name['S3_normal_control']['internal']
  s4 = by_name['S4_all_unavailable']['internal']

  def ledger(report, codename):
    return next(row for row in report['device_ledger']
                if row['codename'] == codename)

  # 2. Version-query failover: both checked, only the failing one is skipped.
  checks.append(_check(
      'C2_s1_both_version_checked',
      'S1: both devices really performed a version query',
      ledger(s1, 'KEY-ALPHA')['version_checked'] and
      ledger(s1, 'KEY-BRAVO')['version_checked']))
  checks.append(_check(
      'C3_s1_failover_selection',
      'S1: unsupported KEY-ALPHA is skipped, KEY-BRAVO is selected',
      ledger(s1, 'KEY-ALPHA')['version_result'] != 'U2F_V2' and
      ledger(s1, 'KEY-BRAVO')['version_result'] == 'U2F_V2' and
      s1['selected_codename'] == 'KEY-BRAVO'))
  checks.append(_check(
      'C4_s1_skipped_device_never_authed',
      'S1: the version-rejected device never receives an auth request',
      ledger(s1, 'KEY-ALPHA')['auth_calls'] == 0 and
      ledger(s1, 'KEY-BRAVO')['auth_calls'] >= 1))
  checks.append(_check(
      'C5_s1_completed',
      'S1: business outcome is COMPLETED after failover',
      s1['business_outcome'] == OUTCOME_COMPLETED and
      by_name['S1_version_failover']['result']['sign_response'] is not None))

  # 3. User-cancel ending, and the no-further-interaction guarantee.
  alpha_s2 = ledger(s2, 'KEY-ALPHA')
  cancel_seq = by_name['S2_user_cancel']['result']['recorder'].sequence_of(
      'user_cancel')
  post_cancel_events = [
      event for event in s2['event_log']
      if event['seq'] > cancel_seq and event['event'] in
      ('device_auth', 'device_prompt', 'device_wink', 'device_signature')
  ]
  checks.append(_check(
      'C6_s2_prompted_then_cancelled',
      'S2: at least one touch prompt was shown before the cancel',
      alpha_s2['prompts'] >= 1 and alpha_s2['cancelled']))
  checks.append(_check(
      'C7_s2_outcome',
      'S2: business outcome is USER_CANCELLED (distinct from timeout/'
      'unavailable)',
      s2['business_outcome'] == OUTCOME_USER_CANCELLED and
      s2['exception_type'] == 'UserCancelledError'))
  checks.append(_check(
      'C8_s2_no_interaction_after_cancel',
      'S2: no auth/prompt/wink/signature interaction is initiated after the '
      'user cancels',
      len(post_cancel_events) == 0,
      detail='post-cancel interactions=%d' % len(post_cancel_events)))
  checks.append(_check(
      'C9_s2_no_signature',
      'S2: no signature is produced for a cancelled interaction',
      by_name['S2_user_cancel']['result']['sign_response'] is None))

  # 4. Normal control case.
  checks.append(_check(
      'C10_s3_completed_on_first_device',
      'S3: KEY-ALPHA passes version check, prompts once and completes',
      s3['selected_codename'] == 'KEY-ALPHA' and
      ledger(s3, 'KEY-ALPHA')['version_result'] == 'U2F_V2' and
      s3['business_outcome'] == OUTCOME_COMPLETED))

  # 5. Device-unavailable ending, distinct from the user-cancel ending.
  checks.append(_check(
      'C11_s4_no_device_before_prompt',
      'S4: both keys fail version check; NoDeviceFoundError is raised before '
      'any prompt or auth',
      s4['business_outcome'] == OUTCOME_DEVICE_UNAVAILABLE and
      s4['exception_type'] == 'NoDeviceFoundError' and
      ledger(s4, 'KEY-ALPHA')['auth_calls'] == 0 and
      ledger(s4, 'KEY-BRAVO')['auth_calls'] == 0 and
      len(by_name['S4_all_unavailable']['result']['recorder']
          .events_named('device_prompt')) == 0))

  # 6. The two failure endings must never be reported with the same code.
  checks.append(_check(
      'C12_distinct_failure_endings',
      'DEVICE_UNAVAILABLE and USER_CANCELLED are separate outcomes',
      s2['business_outcome'] != s4['business_outcome']))

  # 7. Public material never contains internal device details.
  leaks = []
  for item in replayed:
    leaks.extend(public_report_leaks(item['public']))
  checks.append(_check(
      'C13_public_report_redacted',
      'Public reports reference codenames only and never leak serial/path/'
      'ids/internal labels',
      not leaks, detail='leaks=%s' % sorted(set(leaks))))

  return checks
