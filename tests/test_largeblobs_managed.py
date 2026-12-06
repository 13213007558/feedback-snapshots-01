"""Tests for managed Large Blobs updates against an in-memory authenticator.

The :class:`InMemoryCtapDevice` below implements the CTAP 2.1
``authenticatorLargeBlobs`` command on top of the real, chunked
get/set interface (fragment offsets, trailing SHA-256 checksum and staging
of multi-fragment writes). No hardware is involved, and every credential key
and blob payload used here is fictional test data.
"""

from __future__ import annotations

from threading import RLock

import pytest

from fido2 import cbor
from fido2.ctap import CtapDevice, CtapError
from fido2.ctap2 import Ctap2
from fido2.ctap2.blob import (
    BaselineInvalidError,
    LargeBlobs,
    UnconfirmedWriteError,
)
from fido2.hid import CAPABILITY, CTAPHID
from fido2.utils import sha256

# Fictional test credentials (deterministic, not associated with any real
# credential or authenticator).
TARGET_KEY = b"\x11" * 32
OTHER_KEY = b"\x22" * 32
TARGET_BLOB = b"managed device-side settings for the enrolled credential"
TARGET_BLOB_UPDATED = b"updated managed device-side settings for the credential"
OTHER_BLOB = b"settings belonging to a different, unrelated credential"
OTHER_BLOB_NEW = b"new settings written by the other credential's client"
# Incompressible payload, sized so the encrypted array spans several fragments.
BIG_BLOB = bytes((i * 73 + 41) & 0xFF for i in range(900))

MAX_MSG_SIZE = 256
MAX_LARGE_BLOB = 4096

_INFO = {
    1: ["FIDO_2_1"],
    4: {"largeBlobs": True},
    5: MAX_MSG_SIZE,
    13: MAX_LARGE_BLOB,
}


class InMemoryCtapDevice(CtapDevice):
    """A minimal CTAP2 device implementing the chunked Large Blobs command."""

    def __init__(self):
        self._lock = RLock()
        # The stored array, always including its 16 byte checksum suffix.
        self._blob_storage = b""
        # Version bumped each time a complete array is committed; lets tests
        # observe changes without reaching into CBOR payloads.
        self.version = 0
        self.request_log = []
        # Number of write fragments observed in the current write sequence.
        self._write_fragments = 0
        # When >= 0, the write fragment with this zero-based index raises
        # TIMEOUT instead of being acknowledged.
        self.fail_fragment_index = -1
        # When True, a failing final fragment is still committed first,
        # modelling an acknowledgement that is lost after a successful write.
        self.commit_before_fail = False

    @property
    def capabilities(self) -> CAPABILITY:
        return CAPABILITY.CBOR

    def list_devices(self):
        return iter(())

    def call(self, cmd, data=b"", event=None, on_keepalive=None) -> bytes:
        assert cmd == CTAPHID.CBOR
        command = data[0]
        params = cbor.decode(data[1:]) if len(data) > 1 else {}
        if command == Ctap2.CMD.GET_INFO:
            return b"\x00" + cbor.encode(_INFO)
        if command == Ctap2.CMD.LARGE_BLOBS:
            return self._large_blobs(params)
        return self._error(CtapError.ERR.INVALID_COMMAND)

    def _large_blobs(self, params) -> bytes:
        offset = params.get(3, 0)
        get = params.get(1)
        set_data = params.get(2)
        length = params.get(4)

        with self._lock:
            if get is not None:
                return b"\x00" + cbor.encode(
                    {1: self._blob_storage[offset : offset + get]}
                )

            if set_data is not None:
                self.request_log.append((offset, bytes(set_data), length))
                if offset == 0:
                    self._write_fragments = 0
                    # A new write starts: validate the full checksum up front
                    # and stage the expected total length.
                    if length is None:
                        return self._error(CtapError.ERR.MISSING_PARAMETER)
                    self._expected_length = length
                    self._staging = bytearray()
                else:
                    if not hasattr(self, "_staging"):
                        return self._error(CtapError.ERR.INVALID_SEQUENCE)
                    if offset != len(self._staging):
                        return self._error(CtapError.ERR.INVALID_SEQUENCE)

                fragment_index = self._write_fragments
                self._write_fragments += 1

                self._staging.extend(set_data)
                if len(self._staging) > self._expected_length:
                    return self._error(CtapError.ERR.INVALID_LENGTH)

                completes_write = len(self._staging) == self._expected_length
                if completes_write:
                    payload, check = self._staging[:-16], self._staging[-16:]
                    if check != sha256(payload)[:16]:
                        self._staging = bytearray()
                        return self._error(CtapError.ERR.INTEGRITY_FAILURE)
                    if self.commit_before_fail:
                        # Model a write that lands but whose acknowledgement is
                        # lost on the way back to the platform.
                        self._blob_storage = bytes(self._staging)
                        self._staging = bytearray()
                        self.version += 1

                if fragment_index == self.fail_fragment_index:
                    # A lost acknowledgement is a one-off event; later writes
                    # (e.g. a caller retry) go through normally.
                    self.fail_fragment_index = -1
                    return self._error(CtapError.ERR.TIMEOUT)

                if completes_write:
                    self._blob_storage = bytes(self._staging)
                    self._staging = bytearray()
                    self.version += 1
                return b"\x00"

        return self._error(CtapError.ERR.INVALID_PARAMETER)

    @staticmethod
    def _error(code) -> bytes:
        return bytes([int(code)])


@pytest.fixture
def device():
    return InMemoryCtapDevice()


@pytest.fixture
def ctap2(device):
    return Ctap2(device, strict_cbor=True)


@pytest.fixture
def large_blobs(ctap2):
    return LargeBlobs(ctap2)


def _store_two_entries(large_blobs):
    large_blobs.put_blob(TARGET_KEY, TARGET_BLOB)
    large_blobs.put_blob(OTHER_KEY, OTHER_BLOB)


def test_read_baseline_returns_two_entries(large_blobs, device):
    _store_two_entries(large_blobs)

    baseline = large_blobs.read_baseline()
    assert len(baseline.entries) == 2
    assert large_blobs.get_blob(TARGET_KEY) == TARGET_BLOB
    assert large_blobs.get_blob(OTHER_KEY) == OTHER_BLOB
    # The raw bytes carry the trailing checksum and match a fresh re-read.
    assert baseline.raw == large_blobs.read_baseline().raw
    assert device.version == 2


def test_update_preserves_other_entry_on_stale_baseline(large_blobs, device):
    _store_two_entries(large_blobs)

    # First call reads both entries and holds onto a baseline.
    stale_baseline = large_blobs.read_baseline()
    assert len(stale_baseline.entries) == 2

    # A separate client then updates the non-target entry.
    large_blobs.put_blob(OTHER_KEY, OTHER_BLOB_NEW)
    assert large_blobs.get_blob(OTHER_KEY) == OTHER_BLOB_NEW
    other_version = device.version

    # The delayed write based on the stale baseline must be rejected.
    with pytest.raises(BaselineInvalidError):
        large_blobs.update_blob(stale_baseline, TARGET_KEY, TARGET_BLOB_UPDATED)

    # Nothing was written by the rejected update.
    assert device.version == other_version
    assert large_blobs.get_blob(OTHER_KEY) == OTHER_BLOB_NEW
    assert large_blobs.get_blob(TARGET_KEY) == TARGET_BLOB

    # Re-reading and retrying against the current state keeps the new value.
    fresh_baseline = large_blobs.read_baseline()
    large_blobs.update_blob(fresh_baseline, TARGET_KEY, TARGET_BLOB_UPDATED)

    assert large_blobs.get_blob(TARGET_KEY) == TARGET_BLOB_UPDATED
    assert large_blobs.get_blob(OTHER_KEY) == OTHER_BLOB_NEW
    assert len(large_blobs.read_blob_array()) == 2


def test_update_after_reconnect_detects_changed_baseline(device):
    first_ctap = Ctap2(device)
    first_lb = LargeBlobs(first_ctap)
    _store_two_entries(first_lb)

    baseline = first_lb.read_baseline()

    # Simulate a reconnect: a brand new CTAP session over the same storage.
    reconnected_lb = LargeBlobs(Ctap2(device))

    # Another writer changes the array after the reconnect.
    reconnected_lb.put_blob(OTHER_KEY, OTHER_BLOB_NEW)

    # The baseline captured before the reconnect is now invalid.
    with pytest.raises(BaselineInvalidError):
        reconnected_lb.update_blob(baseline, TARGET_KEY, TARGET_BLOB_UPDATED)

    # Re-reading on the live session yields a usable baseline.
    fresh = reconnected_lb.read_baseline()
    reconnected_lb.update_blob(fresh, TARGET_KEY, TARGET_BLOB_UPDATED)
    assert reconnected_lb.get_blob(TARGET_KEY) == TARGET_BLOB_UPDATED
    assert reconnected_lb.get_blob(OTHER_KEY) == OTHER_BLOB_NEW


@pytest.mark.parametrize("commit_before_fail", [False, True])
def test_interrupted_final_fragment_is_unconfirmed(
    large_blobs, device, commit_before_fail
):
    _store_two_entries(large_blobs)
    device.commit_before_fail = commit_before_fail

    baseline = large_blobs.read_baseline()
    assert len(baseline.entries) == 2

    # Determine how many fragments the upcoming write will need.
    fragment_length = large_blobs.max_fragment_length
    expected_array, _ = large_blobs._build_entries(baseline, TARGET_KEY, BIG_BLOB)
    encoded = cbor.encode(expected_array) + sha256(cbor.encode(expected_array))[:16]
    fragment_count = (len(encoded) + fragment_length - 1) // fragment_length
    assert fragment_count >= 3, "test needs a multi-fragment write"

    # Fail the very last fragment, after the earlier ones were acknowledged.
    device.fail_fragment_index = fragment_count - 1

    with pytest.raises(UnconfirmedWriteError) as exc_info:
        large_blobs.update_blob(baseline, TARGET_KEY, BIG_BLOB)
    assert isinstance(exc_info.value.cause, CtapError)
    assert exc_info.value.cause.code == CtapError.ERR.TIMEOUT

    # The caller must re-read rather than assume an outcome.
    if large_blobs.get_blob(TARGET_KEY) == BIG_BLOB:
        # The device committed the new array despite the lost acknowledgement.
        assert commit_before_fail is True
        assert large_blobs.get_blob(OTHER_KEY) == OTHER_BLOB
    else:
        # The device kept the previous array; retry using a fresh baseline.
        assert commit_before_fail is False
        assert large_blobs.get_blob(TARGET_KEY) == TARGET_BLOB
        assert large_blobs.get_blob(OTHER_KEY) == OTHER_BLOB
        retry_baseline = large_blobs.read_baseline()
        large_blobs.update_blob(retry_baseline, TARGET_KEY, BIG_BLOB)

    assert large_blobs.get_blob(TARGET_KEY) == BIG_BLOB
    assert large_blobs.get_blob(OTHER_KEY) == OTHER_BLOB
    assert len(large_blobs.read_blob_array()) == 2


def test_first_fragment_failure_is_not_unconfirmed(large_blobs, device):
    _store_two_entries(large_blobs)
    baseline = large_blobs.read_baseline()

    fragment_length = large_blobs.max_fragment_length
    expected_array, _ = large_blobs._build_entries(baseline, TARGET_KEY, BIG_BLOB)
    encoded = cbor.encode(expected_array) + sha256(cbor.encode(expected_array))[:16]
    assert len(encoded) > fragment_length, "test needs a multi-fragment write"

    # Failing the first fragment leaves the stored array untouched, so the
    # original CTAP error is surfaced rather than an unconfirmed result.
    device.fail_fragment_index = 0
    with pytest.raises(CtapError) as exc_info:
        large_blobs.update_blob(baseline, TARGET_KEY, BIG_BLOB)
    assert exc_info.value.code == CtapError.ERR.TIMEOUT

    assert large_blobs.get_blob(TARGET_KEY) == TARGET_BLOB
    assert large_blobs.get_blob(OTHER_KEY) == OTHER_BLOB


def test_update_only_modifies_managed_credential(large_blobs, device):
    _store_two_entries(large_blobs)
    baseline = large_blobs.read_baseline()

    large_blobs.update_blob(baseline, TARGET_KEY, TARGET_BLOB_UPDATED)

    assert large_blobs.get_blob(TARGET_KEY) == TARGET_BLOB_UPDATED
    assert large_blobs.get_blob(OTHER_KEY) == OTHER_BLOB
    assert len(large_blobs.read_blob_array()) == 2
