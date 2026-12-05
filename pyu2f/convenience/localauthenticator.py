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

"""Convenience class for U2F signing with local security keys."""
import base64
import sys
import threading

from pyu2f import errors
from pyu2f import u2f
from pyu2f.convenience import baseauthenticator
from pyu2f.convenience import confirmation


class LocalAuthenticator(baseauthenticator.BaseAuthenticator):
  """Authenticator wrapper around the native python u2f implementation.

  The classic ``Authenticate`` method is the original synchronous single
  call.  ``StartConfirmation`` additionally returns an optional
  ``ConfirmationHandle`` for one confirmation attempt, allowing a user
  cancellation and a restart on another registered device to overlap
  without a stale result ever reaching the application.
  """

  def __init__(self, origin, device_factory=None, coordinator=None):
    self.origin = origin
    # device_factory(origin) -> U2FInterface.  Defaults to real local HID
    # discovery at call time so patched ``u2f.GetLocalU2FInterface`` in
    # existing tests keeps working.  Tests and local transport doubles
    # inject their own factory.
    self._device_factory = device_factory
    self.coordinator = coordinator or confirmation.ConfirmationCoordinator()

  def Authenticate(self, app_id, challenge_data,
                   print_callback=sys.stderr.write):
    """See base class."""
    device = self._OpenDevice(print_callback)
    outcome = confirmation.OUTCOME_RETURNED
    try:
      return self._AuthenticateChallenges(device, app_id, challenge_data,
                                         print_callback)
    except Exception:
      outcome = 'error:' + _exception_label(sys.exc_info()[1])
      raise
    finally:
      # The single-call path owns its device too: close the transport when
      # a close hook exists and leave an own exit record for diagnostics.
      close_errors, closed_cleanly = confirmation.close_device(device)
      self.coordinator.record_exit(confirmation.DeviceExitRecord(
          mode='single_call',
          outcome=outcome,
          request_id=confirmation.new_request_id('single'),
          device_id=confirmation.device_identity(device),
          closed=closed_cleanly,
          close_errors=close_errors))

  def StartConfirmation(self, app_id, challenge_data,
                        print_callback=sys.stderr.write, device_factory=None):
    """Starts one optional, handle-backed confirmation.

    The confirmation runs on a worker thread and immediately returns a
    ``ConfirmationHandle``.  Each attempt opens its own device through
    ``device_factory`` (or the authenticator's factory / real HID
    discovery), owns its read/write session and closes the device when
    the attempt settles.

    Args:
      app_id: The app_id to authenticate against.
      challenge_data: List of challenge/registered-key dictionaries.
      print_callback: Callback for user-facing prompt messages.
      device_factory: Optional callable ``(origin) -> U2FInterface`` used
          by this attempt only (e.g. a local transport double).

    Returns:
      A ConfirmationHandle for the current confirmation.
    """
    handle = confirmation.ConfirmationHandle(coordinator=self.coordinator)
    self.coordinator.begin(handle)
    factory = device_factory if device_factory is not None else self._device_factory
    thread = threading.Thread(
        target=self._RunConfirmation,
        args=(handle, app_id, challenge_data, print_callback, factory),
        name='pyu2f-confirmation-%s' % handle.id,
        daemon=True)
    handle.attach_thread(thread)
    thread.start()
    return handle

  def IsAvailable(self):
    """See base class."""
    return True

  def _OpenDevice(self, print_callback):
    """Opens the device owned by one operation, with the original prompt."""
    if self._device_factory is not None:
      return self._device_factory(self.origin)
    # If authenticator is not plugged in, prompt
    try:
      return u2f.GetLocalU2FInterface(origin=self.origin)
    except errors.NoDeviceFoundError:
      print_callback('Please insert your security key and press enter...')
      input()
      return u2f.GetLocalU2FInterface(origin=self.origin)

  def _AuthenticateChallenges(self, device, app_id, challenge_data,
                              print_callback, cancel_event=None):
    """Runs the registered-key loop and builds the application material."""
    print_callback('Please touch your security key.\n')

    should_cancel = cancel_event.is_set if cancel_event is not None else None

    for challenge_item in challenge_data:
      if cancel_event is not None and cancel_event.is_set():
        raise errors.ConfirmationCancelledError(
            'Confirmation was cancelled before the next key attempt')
      raw_challenge = challenge_item['challenge']
      key = challenge_item['key']

      try:
        if should_cancel is None:
          result = device.Authenticate(app_id, raw_challenge, [key])
        else:
          result = device.Authenticate(app_id, raw_challenge, [key],
                                      should_cancel=should_cancel)
      except errors.U2FError as e:
        if e.code == errors.U2FError.DEVICE_INELIGIBLE:
          continue
        else:
          raise
      except errors.ConfirmationCancelledError:
        # Cooperative cancellation inside the U2F presence-poll loop.
        raise

      client_data = self._base64encode(result.client_data.GetJson().encode())
      signature_data = self._base64encode(result.signature_data)
      key_handle = self._base64encode(result.key_handle)

      return {
          'clientData': client_data,
          'signatureData': signature_data,
          'applicationId': app_id,
          'keyHandle': key_handle,
      }

    raise errors.U2FError(errors.U2FError.DEVICE_INELIGIBLE)

  def _RunConfirmation(self, handle, app_id, challenge_data,
                        print_callback, device_factory):
    """Worker body: one attempt's device lifecycle and ownership gate."""
    device = None
    outcome = confirmation.OUTCOME_FAILED
    try:
      if device_factory is None:
        device = self._OpenDevice(print_callback)
      else:
        device = device_factory(self.origin)
      confirmation.tag_device(handle, device)

      try:
        material = self._AuthenticateChallenges(
            device, app_id, challenge_data, print_callback,
            cancel_event=handle.cancel_event)
      except errors.ConfirmationCancelledError:
        handle.mark_cancelled(reason=handle.cancel_reason or 'cancelled')
        outcome = confirmation.OUTCOME_CANCELLED
        return

      accepted = self.coordinator.adopt(handle, material)
      if accepted:
        outcome = confirmation.OUTCOME_DELIVERED
      elif handle.cancelled:
        outcome = confirmation.OUTCOME_CANCELLED_LATE_SUPPRESSED
      else:
        outcome = confirmation.OUTCOME_SUPERSEDED_LATE_SUPPRESSED
    except Exception as exc:  # noqa: BLE001 - any device failure settles own attempt
      outcome = confirmation.OUTCOME_FAILED
      handle.mark_failed(exc)
    finally:
      if device is not None:
        close_errors, closed_cleanly = confirmation.close_device(device)
      else:
        close_errors, closed_cleanly = [], False
      record = confirmation.DeviceExitRecord(
          mode='confirmation',
          outcome=outcome,
          handle_id=handle.id,
          device_id=handle.device_id,
          closed=closed_cleanly,
          close_errors=close_errors,
          cancel_reason=handle.cancel_reason,
          error=_exception_label(handle.error) if handle.error is not None else None)
      handle.outcome = outcome
      self.coordinator.record_exit(record)
      handle.mark_finished()

  def _base64encode(self, bytes_data):
      """Helper method to base64 encode and return str result."""
      return base64.urlsafe_b64encode(bytes_data).decode()


def _exception_label(exc):
  if exc is None:
    return None
  return '%s: %s' % (type(exc).__name__, exc)
