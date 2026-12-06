# Copyright (c) 2026 Yubico AB
# All rights reserved.
#
#   Redistribution and use in source and binary forms, with or
#   without modification, are permitted provided that the following
#   conditions are met:
#
#    1. Redistributions of source code must retain the above copyright
#       notice, this list of conditions and the following disclaimer.
#    2. Redistributions in binary form must reproduce the above
#       copyright notice, this list of conditions and the following
#       disclaimer in the documentation and/or other materials provided
#       with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
# "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
# LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
# FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
# COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
# INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
# BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
# LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
# CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
# LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
# ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.

"""Offline regression tests for cancellation of the native Windows client.

``WindowsClient`` talks to the operating system through ctypes. These tests never
load the real DLLs: the Windows-only ctypes entry points are replaced before the
module is imported, and a scripted fake ``WEBAUTHN`` API stands in for the native
dialog and device. Latching ``threading.Event`` objects pin down three moments
of each interaction:

* the native prompt being shown (the makeCredential/getAssertion entry point),
* the operation completing (the entry point returns and fills the output),
* the application cancelling (its ``threading.Event`` releasing ``CancelThread``).

Each operation is issued its own cancellation id, so the assertions can prove
that a cancel targets the interaction that was started, that a completion racing
a cancel yields a single result, and that a stale event from a previous request
can never cancel the next one. Nothing here touches real hardware.
"""

import ctypes
from threading import Event, Thread
from unittest import mock

import pytest

# The Windows modules read ctypes.WinDLL / ctypes.HRESULT at import time. Provide
# stand-ins on non-Windows hosts so the module can be imported offline.
if not hasattr(ctypes, "WinDLL"):
    ctypes.WinDLL = mock.MagicMock()
if not hasattr(ctypes, "HRESULT"):
    ctypes.HRESULT = ctypes.c_long
if not hasattr(ctypes, "windll"):
    ctypes.windll = mock.MagicMock()

from fido2 import cbor  # noqa: E402
from fido2.client import (  # noqa: E402
    ClientError,
    DefaultClientDataCollector,
    win_api,
    windows,
)
from fido2.cose import CoseKey  # noqa: E402
from fido2.utils import sha256  # noqa: E402
from fido2.webauthn import (  # noqa: E402
    Aaguid,
    AttestedCredentialData,
    AuthenticatorData,
    PublicKeyCredentialCreationOptions,
    PublicKeyCredentialRequestOptions,
)

ORIGIN = "https://example.com"
RP = {"id": "example.com", "name": "Example RP"}
USER = {"id": b"user_id", "name": "A. User"}
CHALLENGE = b"Y2hhbGxlbmdl"
WINDOW_HANDLE = 999
_COSE_KEY = {1: 2, 3: -7, -1: 1, -2: b"\x00" * 32, -3: b"\x00" * 32}


def _attestation_bytes(credential_id):
    attested = AttestedCredentialData.create(
        Aaguid.NONE, credential_id, CoseKey.parse(_COSE_KEY)
    )
    auth_data = AuthenticatorData.create(
        sha256(RP["id"].encode()),
        AuthenticatorData.FLAG.UP | AuthenticatorData.FLAG.AT,
        0,
        attested,
    )
    return cbor.encode({"fmt": "none", "attStmt": {}, "authData": auth_data})


class NativeApiHarness:
    """Scripted replacement for the native ``webauthn.dll`` entry points."""

    def __init__(self):
        self.dll = mock.MagicMock()
        self.dll.WebAuthNGetApiVersionNumber.return_value = 9

        self._next_guid = 0
        self.dll.WebAuthNGetCancellationId.side_effect = self._make_cancellation_id

        # Synchronization latches shared with the test threads.
        self.entered = Event()
        self.allow_return = Event()
        self.cancel_observed = Event()

        # Observability of the identifiers handed across the API boundary.
        self.operation_guids = []
        self.cancel_guids = []
        self.operation_calls = 0
        self.cancel_calls = 0
        self.completed = Event()
        self._mode = "cancel"
        self._attestation_pointer = None

        self.dll.WebAuthNAuthenticatorMakeCredential.side_effect = self._make_credential
        self.dll.WebAuthNAuthenticatorGetAssertion.side_effect = self._get_assertion
        self.dll.WebAuthNCancelCurrentOperation.side_effect = self._cancel

    def install(self):
        # Both modules reference the same DLL object through their globals.
        windows.WEBAUTHN = self.dll
        win_api.WEBAUTHN = self.dll
        windows.user32 = mock.MagicMock()
        windows.user32.GetForegroundWindow.return_value = WINDOW_HANDLE

    def reset(self, mode):
        self._mode = mode
        self.entered.clear()
        self.allow_return.clear()
        self.cancel_observed.clear()
        self.completed.clear()
        self.operation_guids.clear()
        self.cancel_guids.clear()
        self.operation_calls = 0
        self.cancel_calls = 0
        self._attestation_pointer = None

    def _make_cancellation_id(self, guid_reference):
        self._next_guid += 1
        guid_reference._obj.Data1 = self._next_guid
        return 0

    def _record_operation(self, options):
        guid = options.pCancellationId.contents
        self.operation_guids.append(bytes(guid))
        self.operation_calls += 1
        self.entered.set()
        assert self.allow_return.wait(5)

    def _make_credential(
        self, handle, rp_ref, user_ref, params_ref, data_ref, options_ref, output_ref
    ):
        assert handle == WINDOW_HANDLE
        self._record_operation(options_ref._obj)
        if self._mode == "cancel":
            raise OSError("operation cancelled by user")
        struct = win_api.WebAuthNCredentialAttestation()
        struct.attestation_object = _attestation_bytes(b"\x01\x02\x03\x04")
        struct.dwVersion = 1
        self._attestation_pointer = ctypes.pointer(struct)
        ctypes.memmove(
            output_ref,
            ctypes.byref(self._attestation_pointer),
            ctypes.sizeof(ctypes.c_void_p),
        )
        self.completed.set()
        return 0

    def _get_assertion(self, handle, rp_id, data_ref, options_ref, output_ref):
        assert handle == WINDOW_HANDLE
        self._record_operation(options_ref._obj)
        if self._mode == "cancel":
            raise OSError("operation cancelled by user")
        struct = win_api.WebAuthNAssertion()
        struct.auth_data = AuthenticatorData.create(
            sha256(RP["id"].encode()), AuthenticatorData.FLAG.UP, 0
        )
        struct.signature = b"signature"
        struct.Credential.id = b"\x01\x02\x03\x04"
        struct.Credential.pwszCredentialType = "public-key"
        self._assertion_pointer = ctypes.pointer(struct)
        ctypes.memmove(
            output_ref,
            ctypes.byref(self._assertion_pointer),
            ctypes.sizeof(ctypes.c_void_p),
        )
        self.completed.set()
        return 0

    def _cancel(self, guid_reference):
        self.cancel_guids.append(bytes(guid_reference._obj))
        self.cancel_calls += 1
        self.cancel_observed.set()
        return 0


@pytest.fixture
def native():
    harness = NativeApiHarness()
    harness.install()
    client = windows.WindowsClient(
        DefaultClientDataCollector(ORIGIN), handle=WINDOW_HANDLE
    )
    return harness, client


def _creation_options():
    return PublicKeyCredentialCreationOptions(
        rp=RP,
        user=USER,
        challenge=CHALLENGE,
        pub_key_cred_params=[{"type": "public-key", "alg": -7}],
    )


def _request_options():
    return PublicKeyCredentialRequestOptions(rp_id=RP["id"], challenge=CHALLENGE)


def _join(thread):
    thread.join(5)
    assert not thread.is_alive()


@pytest.mark.parametrize(
    "invoke, options_factory",
    [
        ("make_credential", _creation_options),
        ("get_assertion", _request_options),
    ],
)
def test_cancel_first_targets_only_the_started_interaction(
    native, invoke, options_factory
):
    harness, client = native
    harness.reset("cancel")
    event = Event()

    def driver():
        assert harness.entered.wait(5)
        event.set()
        # Wait until the cancel actually reached the API with this operation's
        # id before letting the native call return its cancellation error.
        assert harness.cancel_observed.wait(5)
        harness.allow_return.set()

    thread = Thread(target=driver)
    thread.start()
    with pytest.raises(ClientError) as raised:
        getattr(client, invoke)(options_factory(), event)
    _join(thread)

    assert raised.value.code == ClientError.ERR.OTHER_ERROR
    assert harness.operation_calls == 1
    assert harness.cancel_calls == 1
    # The cancel id given to the API must be this operation's own id.
    assert harness.operation_guids == harness.cancel_guids


@pytest.mark.parametrize(
    "invoke, options_factory",
    [
        ("make_credential", _creation_options),
        ("get_assertion", _request_options),
    ],
)
def test_completion_first_returns_single_result_despite_racing_cancel(
    native, invoke, options_factory
):
    harness, client = native
    harness.reset("complete")
    event = Event()

    def driver():
        assert harness.entered.wait(5)
        harness.allow_return.set()  # Native completion wins.
        # Only once the native call has returned does the application signal,
        # so CancelThread.complete() gets to mark the operation finished first.
        assert harness.completed.wait(5)
        event.set()

    thread = Thread(target=driver)
    thread.start()
    result = getattr(client, invoke)(options_factory(), event)
    _join(thread)

    assert result is not None
    # The completed operation is never cancelled.
    assert harness.operation_calls == 1
    assert harness.cancel_calls == 0
    assert harness.cancel_guids == []


def test_cancel_does_not_switch_entry_and_next_request_still_prompts(native):
    harness, client = native

    # First request is cancelled.
    harness.reset("cancel")
    first_event = Event()

    def cancel_driver():
        assert harness.entered.wait(5)
        first_event.set()
        assert harness.cancel_observed.wait(5)
        harness.allow_return.set()

    first_thread = Thread(target=cancel_driver)
    first_thread.start()
    with pytest.raises(ClientError) as first_error:
        client.make_credential(_creation_options(), first_event)
    _join(first_thread)
    assert first_error.value.code == ClientError.ERR.OTHER_ERROR
    cancelled_guid = harness.cancel_guids[0]
    assert first_event.is_set()

    # A second, legitimate request shows its own prompt and completes. The
    # stale first event firing again must not cancel this new interaction.
    harness.reset("complete")
    second_event = Event()

    def complete_driver():
        assert harness.entered.wait(5)  # A fresh native prompt is shown.
        first_event.set()  # Late event from the cancelled request.
        harness.allow_return.set()

    second_thread = Thread(target=complete_driver)
    second_thread.start()
    registration = client.make_credential(_creation_options(), second_event)
    _join(second_thread)

    assert (
        registration.response.attestation_object.auth_data.credential_data.credential_id
        == b"\x01\x02\x03\x04"
    )
    assert harness.operation_calls == 1
    assert harness.cancel_calls == 0
    # The new operation uses a fresh cancellation id, distinct from the first.
    assert harness.operation_guids[0] != cancelled_guid


def test_cancel_thread_complete_suppresses_late_cancel(native):
    # Directly cover the CancelThread race: completion marks the thread done, so
    # a subsequently signalled event must never reach the native cancel API.
    harness, _ = native
    harness.reset("cancel")
    event = Event()
    cancel_thread = windows.CancelThread(event)
    cancel_thread.start()

    operation_guid = bytes(cancel_thread.guid)
    cancel_thread.complete()  # Normal completion before any cancellation.
    event.set()  # A late signal after the operation already finished.
    cancel_thread.join(5)
    assert not cancel_thread.is_alive()

    assert harness.cancel_calls == 0
    assert operation_guid == bytes(cancel_thread.guid)
