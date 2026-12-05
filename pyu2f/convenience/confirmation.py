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

"""Optional per-confirmation handles for overlapping U2F logins.

A pyu2f login may be restarted on another registered device while the
previous confirmation is still in flight: the user cancels the first
prompt and confirms on a second key.  Every confirmation therefore gets
its own ``ConfirmationHandle`` and runs as an independent attempt that
owns its device (open, read/write and close).

The ``ConfirmationCoordinator`` tracks the single currently accepted
handle.  A result that comes back from a cancelled or superseded attempt
is rejected at the ownership gate and is never handed to the application;
the late result only settles that attempt's own exit record and closes
its own device.  Teardown of an old attempt never touches the current
attempt's state.

The classic synchronous ``LocalAuthenticator.Authenticate`` call keeps
working exactly as before; handles are entirely optional.
"""

import threading
import uuid

from pyu2f import errors


# Handle lifecycle states.
STATE_RUNNING = 'running'
STATE_ACCEPTED = 'accepted'
STATE_CANCELLED = 'cancelled'
STATE_STALE = 'stale'
STATE_FAILED = 'failed'

# Per-attempt exit outcomes recorded in DeviceExitRecord.
OUTCOME_DELIVERED = 'delivered'
OUTCOME_CANCELLED = 'cancelled'
OUTCOME_CANCELLED_LATE_SUPPRESSED = 'cancelled_late_result_suppressed'
OUTCOME_SUPERSEDED_LATE_SUPPRESSED = 'superseded_late_result_suppressed'
OUTCOME_FAILED = 'failed'
OUTCOME_RETURNED = 'returned_to_caller'


def new_handle_id():
  """Returns a fresh public identifier for one confirmation handle."""
  return 'confirm-' + uuid.uuid4().hex[:12]


def new_request_id(prefix):
  """Returns a fresh identifier for a non-handle (single-call) operation."""
  return prefix + '-' + uuid.uuid4().hex[:12]


def device_identity(device):
  """Returns the stable public identity of the transport owned by device."""
  security_key = getattr(device, 'security_key', None)
  transport = getattr(security_key, 'transport', None)
  if transport is not None:
    device_id = getattr(transport, 'device_id', None)
    if isinstance(device_id, str) and device_id:
      return device_id
    codename = getattr(transport, 'codename', None)
    if isinstance(codename, str) and codename:
      return codename
  return None


def tag_device(handle, device):
  """Associates the device transport with the attempt that owns it.

  Transport doubles (and any transport that exposes the attribute) can
  then record which confirmation request closed them.
  """
  security_key = getattr(device, 'security_key', None)
  transport = getattr(security_key, 'transport', None)
  if transport is not None:
    try:
      transport.confirmation_handle_id = handle.id
    except Exception:  # noqa: BLE001 - tagging is observational only
      pass
  handle.device_id = device_identity(device)


def close_device(device):
  """Closes every closeable layer owned by one attempt.

  Cleanup is best effort and must never raise: a failure while closing an
  old device is captured on that attempt's own exit record and can never
  undo another attempt's result.

  Returns a tuple ``(close_errors, closed_cleanly)`` where
  ``close_errors`` is a list of ``{'layer', 'method', 'error'}`` dicts
  for close calls that raised and ``closed_cleanly`` is True when at least
  one close hook was invoked and every invoked hook returned without error.
  Transports without an explicit close hook (the bundled HID backends
  release their OS handles via ``__del__``) report ``False`` with no
  errors.
  """
  close_errors = []
  close_attempted = 0
  close_succeeded = 0
  seen = set()

  def close_object(obj, layer):
    nonlocal close_attempted, close_succeeded
    if obj is None or id(obj) in seen:
      return
    seen.add(id(obj))
    for method_name in ('close', 'Close', 'CloseDevice'):
      closer = getattr(obj, method_name, None)
      if callable(closer):
        close_attempted += 1
        try:
          closer()
          close_succeeded += 1
        except Exception as exc:  # noqa: BLE001 - cleanup errors are recorded
          close_errors.append({
              'layer': layer,
              'method': method_name,
              'error': '%s: %s' % (type(exc).__name__, exc),
          })
        return

  security_key = getattr(device, 'security_key', None)
  transport = getattr(security_key, 'transport', None)
  if transport is not None:
    close_object(transport, 'transport')
    close_object(getattr(transport, 'hid_device', None), 'hid_device')
  close_object(device, 'u2f_interface')
  closed_cleanly = close_attempted > 0 and close_succeeded == close_attempted
  return close_errors, closed_cleanly


class DeviceExitRecord(object):
  """Exit/cleanup observation of exactly one operation.

  Each attempt appends its own record only, so a support/diagnostics page
  can tell which confirmation request exited and whether its device was
  closed cleanly.
  """

  def __init__(self, mode, outcome, handle_id=None, request_id=None,
               device_id=None, closed=False, close_errors=None,
               cancel_reason=None, error=None):
    self.mode = mode  # 'confirmation' or 'single_call'
    self.outcome = outcome
    self.handle_id = handle_id
    self.request_id = request_id
    self.device_id = device_id
    self.closed = closed
    self.close_errors = close_errors or []
    self.cancel_reason = cancel_reason
    self.error = error

  def to_dict(self):
    return {
        'mode': self.mode,
        'outcome': self.outcome,
        'handle_id': self.handle_id,
        'request_id': self.request_id,
        'device_id': self.device_id,
        'closed': self.closed,
        'close_errors': list(self.close_errors),
        'cancel_reason': self.cancel_reason,
        'error': self.error,
    }


class ConfirmationHandle(object):
  """Ownership token for one optional confirmation attempt.

  ``cancel()`` takes effect immediately: the cancellation event is set
  before any in-flight device read returns.  When the late result arrives
  the coordinator rejects it because this handle is cancelled (or no
  longer current); the handle never exposes that material as its result.
  """

  def __init__(self, coordinator=None, handle_id=None):
    self.id = handle_id or new_handle_id()
    self.coordinator = coordinator
    self.cancel_event = threading.Event()
    self._finished = threading.Event()
    self._lock = threading.Lock()
    self._state = STATE_RUNNING
    self._result = None
    self._error = None
    self._cancel_reason = None
    self._thread = None
    self.device_id = None
    self.outcome = None
    self.late_result = None

  @property
  def state(self):
    with self._lock:
      return self._state

  @property
  def cancelled(self):
    return self.cancel_event.is_set()

  @property
  def cancel_reason(self):
    with self._lock:
      return self._cancel_reason

  @property
  def result(self):
    with self._lock:
      return self._result

  @property
  def error(self):
    with self._lock:
      return self._error

  @property
  def thread(self):
    return self._thread

  def attach_thread(self, thread):
    self._thread = thread

  def cancel(self, reason='user_cancelled'):
    """Requests cancellation of this confirmation.

    Returns True when the handle was still running and this call moved it
    to the cancelled state.  Cancellation is cooperative: an in-flight
    device read may still return, but its result will be suppressed.
    """
    self.cancel_event.set()
    transitioned = False
    with self._lock:
      if self._state == STATE_RUNNING:
        self._state = STATE_CANCELLED
        self._cancel_reason = reason
        transitioned = True
      elif self._cancel_reason is None:
        self._cancel_reason = reason
    if self.coordinator is not None:
      self.coordinator.on_handle_cancelled(self)
    return transitioned

  def mark_accepted(self, material):
    with self._lock:
      self._state = STATE_ACCEPTED
      self._result = material

  def mark_stale(self, late_material=None):
    with self._lock:
      self.late_result = self._material_fingerprint(late_material)
      if self._state == STATE_RUNNING:
        self._state = STATE_STALE

  def mark_cancelled(self, reason=None):
    with self._lock:
      if reason is not None:
        self._cancel_reason = reason
      if self._state == STATE_RUNNING:
        self._state = STATE_CANCELLED

  def mark_failed(self, error):
    with self._lock:
      self._error = error
      if self._state == STATE_RUNNING:
        self._state = STATE_FAILED

  def mark_finished(self):
    self._finished.set()

  def join(self, timeout=None):
    """Waits for the worker thread to finish; returns False on timeout."""
    thread = self._thread
    if thread is None:
      return True
    thread.join(timeout)
    return not thread.is_alive()

  def wait(self, timeout=None):
    """Blocks until the attempt settles and returns accepted material.

    Raises ``errors.ConfirmationCancelledError`` for cancelled/stale
    handles and re-raises the worker error for failed attempts.
    """
    if not self._finished.wait(timeout):
      raise errors.ConfirmationCancelledError(
          'Timed out waiting for confirmation %s' % self.id)
    state = self.state
    if state == STATE_ACCEPTED:
      return self.result
    if state == STATE_FAILED:
      raise self._error
    raise errors.ConfirmationCancelledError(
        'Confirmation %s has no accepted result (state=%s)' % (self.id, state))

  @staticmethod
  def _material_fingerprint(material):
    if not isinstance(material, dict):
      return None
    return {
        'keyHandle': material.get('keyHandle'),
        'applicationId': material.get('applicationId'),
    }


class ConfirmationCoordinator(object):
  """Tracks the current confirmation and append-only exit records.

  The coordinator is the single ownership gate for handle-based
  confirmations.  Only the handle currently registered as current (and
  not cancelled) can deliver material through ``adopt``.  Exit records
  are append-only and each worker appends just its own record, so old
  attempts cannot revoke the new confirmation.
  """

  def __init__(self, delivery_sink=None):
    self._lock = threading.RLock()
    self._current = None
    self._handles = {}
    self.exit_records = []
    self.delivery_sink = delivery_sink

  def begin(self, handle):
    """Registers a fresh handle and makes it the current confirmation."""
    with self._lock:
      self._handles[handle.id] = handle
      self._current = handle
    return handle

  def register(self, handle):
    with self._lock:
      self._handles[handle.id] = handle
    return handle

  def set_current(self, handle):
    with self._lock:
      self._current = handle
    return handle

  @property
  def current_handle(self):
    with self._lock:
      return self._current

  def on_handle_cancelled(self, handle):
    """Detaches the current pointer only when the cancelled handle is current."""
    with self._lock:
      if self._current is handle:
        self._current = None

  def adopt(self, handle, material):
    """Ownership gate for a completed confirmation.

    Returns True when this handle is the current, non-cancelled attempt
    and the material was handed to the delivery sink.  Otherwise the
    late material is recorded on the handle as stale and suppressed.
    """
    with self._lock:
      is_current = self._current is handle
      cancelled = handle.cancelled
      if not is_current or cancelled:
        handle.mark_stale(material)
        return False
      handle.mark_accepted(material)
      sink = self.delivery_sink
    if sink is not None:
      sink(material, handle)
    return True

  def record_exit(self, record):
    with self._lock:
      self.exit_records.append(record)
    return record

  def export_exit_records(self):
    with self._lock:
      return [record.to_dict() for record in self.exit_records]

  def snapshot(self):
    with self._lock:
      return {
          'current_handle_id': self._current.id if self._current is not None else None,
          'handles': {
              handle_id: {
                  'state': handle.state,
                  'device_id': handle.device_id,
                  'cancelled': handle.cancelled,
              }
              for handle_id, handle in self._handles.items()
          },
          'exit_records': [record.to_dict() for record in self.exit_records],
      }
