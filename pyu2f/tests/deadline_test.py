# Copyright 2016 Google Inc. All Rights Reserved.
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

"""End to end tests for the absolute user-presence deadline.

These tests drive the real u2f/hardware/hidtransport stack against two
in-memory fake HID devices and a single fake monotonic clock. Device
discovery, busy retries, HID reads and user-presence waits all draw from
the same absolute deadline.
"""
import mock
import unittest

from pyu2f import errors
from pyu2f import hidtransport
from pyu2f import model
from pyu2f import u2f
from pyu2f.convenience import localauthenticator
from pyu2f.tests.lib import util


# Status words used by the simulated security key.
SW_NO_ERROR = bytearray([0x90, 0x00])
SW_TUP_REQUIRED = bytearray([0x69, 0x85])

# Fake clock increments: every exchange and every retry backoff costs budget.
HID_EXCHANGE_COST = 0.1
TUP_BACKOFF = 0.5


class FakeClock(object):
  """Monotonic clock advanced explicitly by the code under test.

  time.monotonic() reports the current fake time while time.sleep() advances
  the clock instead of blocking. The same instance is patched into every
  layer so there is exactly one notion of elapsed time.
  """

  def __init__(self, start=1000.0):
    self.now = start
    self.sleeps = []

  def monotonic(self):
    return self.now

  def sleep(self, seconds):
    self.sleeps.append(seconds)
    self.now += seconds

  def advance(self, seconds):
    self.now += seconds


class ScriptedHidDevice(util.FakeHidDevice):
  """Fake device whose MSG replies are scripted per U2F command.

  Each completed HID exchange charges the fake clock, simulating the time a
  real device and USB round trip would consume.
  """

  def __init__(self, cid_to_allocate, clock, msg_responses,
               busy_on_first_msg=0):
    super(ScriptedHidDevice, self).__init__(cid_to_allocate)
    self.clock = clock
    self.msg_responses = list(msg_responses)
    self.msg_attempts = 0
    # Armed lazily so the INIT handshake always completes; the busy state
    # applies to the first application (MSG) exchange instead.
    self.busy_on_first_msg = busy_on_first_msg

  def InternalGenerateReply(self):
    if self.init_packet.cmd == hidtransport.UsbHidTransport.U2FHID_INIT:
      nonce = self.init_packet.payload[0:8]
      self.reply = nonce + self.cid_to_allocate + bytearray(
          b'\x01\x00\x00\x00\x00')
      self.clock.advance(HID_EXCHANGE_COST)
      # INIT has now completed; arm busy replies for the first MSG exchange.
      if self.busy_on_first_msg:
        self.SetChannelBusyCount(self.busy_on_first_msg)
        self.busy_on_first_msg = 0
    elif self.init_packet.cmd == hidtransport.UsbHidTransport.U2FHID_PING:
      self.reply = self.init_packet.payload
      self.clock.advance(HID_EXCHANGE_COST)
    elif self.init_packet.cmd == hidtransport.UsbHidTransport.U2FHID_WINK:
      self.reply = bytearray()
      self.clock.advance(HID_EXCHANGE_COST)
    elif self.init_packet.cmd == hidtransport.UsbHidTransport.U2FHID_MSG:
      self.reply = self._NextMsgReply()
      self.clock.advance(HID_EXCHANGE_COST)
    else:
      raise util.UnsupportedCommandError()

  def _NextMsgReply(self):
    # The first byte of the APDU body is the instruction (CLA, INS...).
    ins = self.packet_body[1]
    if ins == 0x03:  # CMD_VERSION
      return bytearray(b'U2F_V2') + SW_NO_ERROR
    responses = self.msg_responses
    if not responses:
      raise AssertionError('Unexpected extra MSG request to fake device')
    reply = responses.pop(0)
    self.msg_attempts += 1
    return reply


def MakeU2FDescriptor(path):
  return {
      'vendor_id': 4176,
      'product_id': 1031,
      'path': path,
      'usage': 1,
      'usage_page': 0xf1d0,
  }


def PatchTime(clock):
  """Patches the single fake clock into all time-aware modules."""
  return [
      mock.patch.object(hidtransport, 'time', clock),
      mock.patch.object(u2f, 'time', clock),
      mock.patch.object(localauthenticator, 'time', clock),
  ]


class DeadlineIntegrationTest(unittest.TestCase):

  def _BuildHidMock(self, devices):
    hid_mock = mock.MagicMock()
    hid_mock.Enumerate.return_value = [
        MakeU2FDescriptor('path%d' % i) for i in range(len(devices))
    ]
    hid_mock.Open.side_effect = devices
    return hid_mock

  def _EnterPatches(self, clock, devices):
    hid_mock = self._BuildHidMock(devices)
    patches = PatchTime(clock)
    patches.append(mock.patch.object(hidtransport, 'hid', hid_mock))
    for p in patches:
      p.start()
      self.addCleanup(p.stop)
    return hid_mock

  def testBusyFirstDeviceSucceedsOnSecondWithinDeadline(self):
    clock = FakeClock()
    # First device is busy for both attempts of a single exchange, which
    # exhausts the transport retry loop and surfaces a HidError during
    # discovery, so it is skipped in favor of the second device.
    busy_device = ScriptedHidDevice(bytearray([0, 0, 0, 1]), clock,
                                    msg_responses=[], busy_on_first_msg=2)
    # Second device asks for presence once, then signs on the next attempt.
    ready_device = ScriptedHidDevice(
        bytearray([0, 0, 0, 2]), clock,
        msg_responses=[SW_TUP_REQUIRED, bytearray([0x01, 0x02]) + SW_NO_ERROR])
    devices = [busy_device, ready_device]
    hid_mock = self._EnterPatches(clock, devices)

    authenticator = localauthenticator.LocalAuthenticator('test_origin')
    challenge_data = [{
        'key': model.RegisteredKey(bytearray(b'key-handle')),
        'challenge': b'challenge',
    }]

    response = authenticator.Authenticate(
        'test_app_id', challenge_data,
        print_callback=lambda _msg: None, timeout_seconds=10)

    # A response came back from the second device.
    self.assertIn('signatureData', response)

    # Both transports were opened and exactly one Close per open transport.
    self.assertEqual(hid_mock.Open.call_count, 2)
    self.assertEqual(busy_device.close_count, 1)
    self.assertTrue(busy_device.closed)
    self.assertEqual(ready_device.close_count, 1)
    self.assertTrue(ready_device.closed)

    # The first device never received an application message: its only
    # traffic was the INIT handshake plus two busy-error exchanges.
    self.assertEqual(busy_device.msg_attempts, 0)
    # The second device saw one TUP-required attempt followed by success.
    self.assertEqual(ready_device.msg_attempts, 2)

    # Every retry slept against the shared clock; no real blocking occurred.
    self.assertTrue(clock.sleeps)
    for slept in clock.sleeps:
      self.assertGreaterEqual(slept, 0)
    # Total elapsed stays within the single 10 second deadline.
    self.assertLess(clock.now - 1000.0, 10.0)

  def testUserConfirmationAfterDeadlineTimesOut(self):
    clock = FakeClock()
    # The key never confirms presence; every attempt asks for touch.
    slow_device = ScriptedHidDevice(
        bytearray([0, 0, 0, 2]), clock,
        msg_responses=[SW_TUP_REQUIRED] * 30)
    devices = [slow_device]
    hid_mock = self._EnterPatches(clock, devices)

    authenticator = localauthenticator.LocalAuthenticator('test_origin')
    challenge_data = [{
        'key': model.RegisteredKey(bytearray(b'key-handle')),
        'challenge': b'challenge',
    }]

    with self.assertRaises(errors.U2FError) as cm:
      authenticator.Authenticate(
          'test_app_id', challenge_data,
          print_callback=lambda _msg: None, timeout_seconds=2)

    self.assertEqual(cm.exception.code, errors.U2FError.TIMEOUT)

    # The absolute deadline stopped the loop well before 30 attempts.
    # Each attempt costs an exchange (0.1s) plus a wink and backoff (0.5s).
    self.assertLess(slow_device.msg_attempts, 30)
    self.assertGreater(slow_device.msg_attempts, 0)

    # The deadline is absolute: elapsed simulated time never exceeds it by
    # more than one bounded backoff, regardless of how many retries ran.
    self.assertLessEqual(clock.now - 1000.0, 2.0 + TUP_BACKOFF + 0.001)

    # The single opened transport was still cleaned up on the timeout path.
    self.assertEqual(hid_mock.Open.call_count, 1)
    self.assertEqual(slow_device.close_count, 1)
    self.assertTrue(slow_device.closed)


class RetryBudgetTest(unittest.TestCase):

  def testRetriesDoNotResetDeadline(self):
    clock = FakeClock(start=0.0)
    deadline = 3.0
    seen_attempts = []

    with mock.patch.object(u2f, 'time', clock):
      for attempt in u2f.AuthenticationAttempts(30, deadline):
        seen_attempts.append(attempt)
        # Each pass burns budget but must not extend the deadline.
        clock.advance(1.0)

    # Attempts at t=0, 1, 2 are allowed; t=3 is at the deadline and stops.
    self.assertEqual(seen_attempts, [0, 1, 2])

  def testNoDeadlineKeepsHistoricalFixedRetryCount(self):
    # Without the new option, the full historical retry count is preserved.
    attempts = list(u2f.AuthenticationAttempts(30, None))
    self.assertEqual(attempts, list(range(30)))


class TransportDeadlineTest(unittest.TestCase):

  def testExpiredDeadlineStopsBeforeHidRead(self):
    clock = FakeClock()
    fake_dev = util.FakeHidDevice(bytearray([0, 0, 0, 1]),
                                  bytearray([0x01, 0x90, 0x00]))
    with mock.patch.object(hidtransport, 'time', clock):
      transport = hidtransport.UsbHidTransport(fake_dev)
      with self.assertRaises(errors.HardwareError):
        transport.SendMsgBytes([0x00, 0x01, 0x00, 0x00],
                               deadline=clock.monotonic() - 1)
      transport.Close()
    # The expired deadline prevented any further packet write.
    self.assertTrue(fake_dev.closed)
    self.assertEqual(fake_dev.close_count, 1)

  def testBusyRetryIsBoundedByRemainingDeadline(self):
    clock = FakeClock()
    # Two busy replies exhaust the normal two-attempt retry loop; with the
    # deadline already reached the backoff must short-circuit immediately.
    fake_dev = util.FakeHidDevice(bytearray([0, 0, 0, 1]),
                                  bytearray([0x01, 0x90, 0x00]))
    with mock.patch.object(hidtransport, 'time', clock):
      transport = hidtransport.UsbHidTransport(fake_dev)
      fake_dev.SetChannelBusyCount(2)
      deadline = clock.monotonic()  # already expired
      with self.assertRaises(errors.HardwareError):
        transport.SendMsgBytes([0x00, 0x01, 0x00, 0x00], deadline=deadline)
    # No blocking sleep was scheduled when no budget remained.
    self.assertEqual(clock.sleeps, [])


if __name__ == '__main__':
  unittest.main()
