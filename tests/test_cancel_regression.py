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

"""Offline regression tests for cancellation of the generic CTAP client.

These tests exercise ``Fido2Client`` end to end against an in-memory HID device.
No real hardware is involved: a scripted ``CtapHidConnection`` plays the role of
the authenticator, while a latched ``UserInteraction`` plays the role of the
client prompt. Threading latches give deterministic control over the ordering
of three moments of every interaction:

* the prompt (driven by a UPNEEDED keep-alive),
* the device completing the operation (a CBOR response),
* the application cancelling (its ``threading.Event`` being set).

The point under test is that cancelling terminates exactly the interaction that
was started, that a completion racing a cancel yields a single result, and that
a stale event from an earlier request can never cancel a later one.
"""

import struct
from threading import Condition, Event, Thread
from unittest import mock

import pytest

from fido2 import cbor
from fido2.client import (
    ClientError,
    DefaultClientDataCollector,
    Fido2Client,
    UserInteraction,
)
from fido2.cose import CoseKey
from fido2.ctap import STATUS, CtapError
from fido2.hid import CAPABILITY, CTAPHID, CtapHidDevice
from fido2.utils import sha256
from fido2.webauthn import (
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

_PACKET_SIZE = 1024  # Large enough that every request fits in one HID packet.
_CHANNEL = 0x01020304
_BROADCAST_CHANNEL = 0xFFFFFFFF
_TYPE_INIT = 0x80

# A minimal, fixed GET_INFO response: CTAP 2.0, no PIN/UV configured.
_INFO = cbor.encode({1: ["FIDO_2_0"], 4: {"plat": False, "clientPin": False}})
_COSE_KEY = {1: 2, 3: -7, -1: 1, -2: b"\x00" * 32, -3: b"\x00" * 32}


def _make_credential_response(counter):
    credential_id = bytes([counter])
    attested = AttestedCredentialData.create(
        Aaguid.NONE, credential_id, CoseKey.parse(_COSE_KEY)
    )
    auth_data = AuthenticatorData.create(
        sha256(RP["id"].encode()),
        AuthenticatorData.FLAG.UP | AuthenticatorData.FLAG.AT,
        counter,
        attested,
    )
    # CTAP makeCredential response: 1=fmt, 2=authData, 3=attStmt.
    return cbor.encode({1: "none", 2: auth_data, 3: {}})


def _assertion_response(counter):
    auth_data = AuthenticatorData.create(
        sha256(RP["id"].encode()), AuthenticatorData.FLAG.UP, counter
    )
    # CTAP getAssertion response: 1=credential, 2=authData, 3=signature.
    return cbor.encode(
        {
            1: {"type": "public-key", "id": b"\x01\x02\x03\x04"},
            2: auth_data,
            3: b"signature",
        }
    )


class ScriptedHidConnection:
    """An in-memory ``CtapHidConnection`` driven by the test.

    INIT and GET_INFO are answered immediately. Any user-action command
    (makeCredential/getAssertion) parks the reader instead of answering, so the
    test thread can decide when to send keep-alives, the completion, or an
    error relative to the application's cancel event.
    """

    def __init__(self):
        self._incoming = []
        self._condition = Condition()
        self._park_armed = False
        self.parked = Event()
        self.packets_written = []

    def _frame(self, channel, command, payload):
        packet = (
            struct.pack(">IBH", channel, _TYPE_INIT | command, len(payload)) + payload
        )
        return packet.ljust(_PACKET_SIZE, b"\x00")

    def _push(self, packet):
        with self._condition:
            self._incoming.append(packet)
            self._condition.notify_all()

    def write_packet(self, data):
        self.packets_written.append(bytes(data))
        command = struct.unpack_from(">B", data, 4)[0] & 0x7F
        if command == CTAPHID.INIT:
            nonce = data[7:15]
            response = nonce + struct.pack(
                ">IBBBBB", _CHANNEL, 2, 0, 0, 0, CAPABILITY.CBOR
            )
            # The INIT response always carries the broadcast channel id.
            self._push(self._frame(_BROADCAST_CHANNEL, CTAPHID.INIT, response))
        elif command == CTAPHID.CBOR:
            cbor_command = data[7]
            if cbor_command == 0x04:  # GET_INFO
                self._push(self._frame(_CHANNEL, CTAPHID.CBOR, b"\x00" + _INFO))
            else:  # A user-action command: wait for the test to script the result.
                with self._condition:
                    self._park_armed = True

    def read_packet(self):
        with self._condition:
            if self._park_armed and not self._incoming:
                self.parked.set()
            while not self._incoming:
                self._condition.wait(0.05)
            return self._incoming.pop(0)

    def close(self):
        pass

    def send_keepalive(self, status):
        self._push(self._frame(_CHANNEL, CTAPHID.KEEPALIVE, bytes([int(status)])))

    def send_cbor(self, payload):
        self._push(self._frame(_CHANNEL, CTAPHID.CBOR, b"\x00" + payload))

    def send_error(self, code):
        self._push(self._frame(_CHANNEL, CTAPHID.ERROR, bytes([int(code)])))

    def wait_until_parked(self):
        assert self.parked.wait(5)
        self.parked.clear()
        with self._condition:
            self._park_armed = False

    def cancel_packets(self, since=0):
        return [
            packet
            for packet in self.packets_written[since:]
            if struct.unpack_from(">I", packet)[0] == _CHANNEL
            and (struct.unpack_from(">B", packet, 4)[0] & 0x7F) == CTAPHID.CANCEL
        ]


class RecordingInteraction(UserInteraction):
    """Records prompts instead of showing a real window; never blocks."""

    def __init__(self):
        self.prompt_count = 0
        self.prompted = Event()

    def prompt_up(self):
        self.prompt_count += 1
        self.prompted.set()


@pytest.fixture
def harness():
    connection = ScriptedHidConnection()
    descriptor = mock.Mock(report_size_out=_PACKET_SIZE, report_size_in=_PACKET_SIZE)
    device = CtapHidDevice(descriptor, connection)
    interaction = RecordingInteraction()
    client = Fido2Client(device, DefaultClientDataCollector(ORIGIN), interaction)
    return client, connection, interaction


def _creation_options():
    return PublicKeyCredentialCreationOptions(
        rp=RP,
        user=USER,
        challenge=CHALLENGE,
        pub_key_cred_params=[{"type": "public-key", "alg": -7}],
        authenticator_selection={"userVerification": "discouraged"},
    )


def _request_options():
    return PublicKeyCredentialRequestOptions(
        rp_id=RP["id"],
        challenge=CHALLENGE,
        user_verification="discouraged",
    )


def _drive_prompt(connection, interaction):
    """Common lead-in: device asks for touch, client surfaces the prompt."""
    connection.wait_until_parked()
    interaction.prompted.clear()
    connection.send_keepalive(STATUS.UPNEEDED)
    assert interaction.prompted.wait(5)
    assert interaction.prompt_count >= 1


def test_cancel_first_ends_only_the_started_interaction(harness):
    client, connection, interaction = harness
    event = Event()
    writes_before = len(connection.packets_written)

    def driver():
        _drive_prompt(connection, interaction)
        # The application cancels while the authenticator is still waiting.
        event.set()
        # A further keep-alive lets the read loop observe the set event and
        # transmit the HID CANCEL before the error terminates the exchange.
        connection.send_keepalive(STATUS.UPNEEDED)
        connection.send_error(CtapError.ERR.KEEPALIVE_CANCEL)

    thread = Thread(target=driver)
    thread.start()
    with pytest.raises(ClientError) as raised:
        client.make_credential(_creation_options(), event)
    thread.join(5)
    assert not thread.is_alive()

    assert raised.value.code == ClientError.ERR.TIMEOUT
    assert interaction.prompt_count == 1
    # Exactly one CANCEL packet, carrying the device's active channel id.
    assert len(connection.cancel_packets(writes_before)) == 1


def test_completion_first_returns_single_success_despite_racing_cancel(harness):
    client, connection, interaction = harness
    event = Event()
    payload = _make_credential_response(11)
    writes_before = len(connection.packets_written)

    def driver():
        _drive_prompt(connection, interaction)
        # The device completes first; the cancel signal races in afterwards.
        connection.send_cbor(payload)
        event.set()

    thread = Thread(target=driver)
    thread.start()
    result = client.make_credential(_creation_options(), event)
    thread.join(5)
    assert not thread.is_alive()

    # The application gets exactly one result: the success, not an error.
    assert (
        result.response.attestation_object.auth_data.credential_data.credential_id
        == bytes([11])
    )
    assert interaction.prompt_count == 1
    # A completed interaction must not have emitted a CANCEL packet.
    assert connection.cancel_packets(writes_before) == []


def test_stale_event_from_first_request_cannot_cancel_second(harness):
    client, connection, interaction = harness
    first_event = Event()
    second_event = Event()

    # Request 1: prompt, then the application cancels -> TIMEOUT, one CANCEL.
    def cancel_driver():
        _drive_prompt(connection, interaction)
        first_event.set()
        connection.send_keepalive(STATUS.UPNEEDED)
        connection.send_error(CtapError.ERR.KEEPALIVE_CANCEL)

    first_thread = Thread(target=cancel_driver)
    first_thread.start()
    with pytest.raises(ClientError) as first_error:
        client.make_credential(_creation_options(), first_event)
    first_thread.join(5)
    assert not first_thread.is_alive()
    assert first_error.value.code == ClientError.ERR.TIMEOUT
    assert first_event.is_set()

    # Request 2 starts a brand new interaction and reaches its prompt. Only
    # once it is interacting does the (already stale) first event fire again.
    second_payload = _make_credential_response(22)
    writes_before_second = len(connection.packets_written)
    prompts_before_second = interaction.prompt_count

    def second_driver():
        _drive_prompt(connection, interaction)
        # The late event of request 1 arrives after request 2 is interacting.
        first_event.set()
        # The second device completes normally; its own event is never set.
        connection.send_cbor(second_payload)

    second_thread = Thread(target=second_driver)
    second_thread.start()
    result = client.make_credential(_creation_options(), second_event)
    second_thread.join(5)
    assert not second_thread.is_alive()

    assert (
        result.response.attestation_object.auth_data.credential_data.credential_id
        == bytes([22])
    )
    # The second interaction prompted afresh and was not cancelled.
    assert interaction.prompt_count == prompts_before_second + 1
    assert connection.cancel_packets(writes_before_second) == []
    assert not second_event.is_set()


def test_get_assertion_cancel_first_times_out(harness):
    client, connection, interaction = harness
    event = Event()
    writes_before = len(connection.packets_written)

    def driver():
        _drive_prompt(connection, interaction)
        event.set()
        connection.send_keepalive(STATUS.UPNEEDED)
        connection.send_error(CtapError.ERR.KEEPALIVE_CANCEL)

    thread = Thread(target=driver)
    thread.start()
    with pytest.raises(ClientError) as raised:
        client.get_assertion(_request_options(), event)
    thread.join(5)
    assert not thread.is_alive()

    assert raised.value.code == ClientError.ERR.TIMEOUT
    assert interaction.prompt_count == 1
    assert len(connection.cancel_packets(writes_before)) == 1


def test_get_assertion_completes_after_prior_cancel(harness):
    client, connection, interaction = harness
    first_event = Event()
    second_event = Event()

    def cancel_driver():
        _drive_prompt(connection, interaction)
        first_event.set()
        connection.send_keepalive(STATUS.UPNEEDED)
        connection.send_error(CtapError.ERR.KEEPALIVE_CANCEL)

    first_thread = Thread(target=cancel_driver)
    first_thread.start()
    with pytest.raises(ClientError):
        client.get_assertion(_request_options(), first_event)
    first_thread.join(5)
    assert not first_thread.is_alive()

    payload = _assertion_response(33)

    def complete_driver():
        _drive_prompt(connection, interaction)
        connection.send_cbor(payload)

    second_thread = Thread(target=complete_driver)
    second_thread.start()
    selection = client.get_assertion(_request_options(), second_event)
    second_thread.join(5)
    assert not second_thread.is_alive()

    response = selection.get_response(0)
    assert response.raw_id == b"\x01\x02\x03\x04"
    assert interaction.prompt_count == 2
    assert not second_event.is_set()
