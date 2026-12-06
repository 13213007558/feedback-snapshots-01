# Copyright (c) 2020 Yubico AB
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

from __future__ import annotations

import os
import struct
import zlib
from dataclasses import dataclass
from typing import Any, Mapping, Sequence, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .. import cbor
from ..ctap import CtapError
from ..utils import sha256
from .base import Ctap2, Info
from .pin import PinProtocol, _PinUv


class BaselineInvalidError(Exception):
    """Raised when a Large Blobs array changed between reading and writing.

    The baseline captured before a managed update no longer matches the contents
    held by the authenticator, typically because another writer committed a new
    array (or the device was reconnected and its contents changed) in the
    meantime. No data was written; the array must be re-read and the update
    re-evaluated against the current entries.
    """


class UnconfirmedWriteError(Exception):
    """Raised when a Large Blobs write may or may not have been committed.

    At least one fragment of a multi-fragment write was acknowledged, but the
    final fragment could not be confirmed. The resulting state of the array is
    unknown: the authenticator may either have committed the new array or kept
    the previous one. The caller must not blindly retry; instead it should
    re-read the array and only then decide whether another attempt is needed.

    :ivar cause: The original transport error that interrupted the final
        fragment.
    """

    def __init__(self, cause: BaseException):
        self.cause = cause
        super().__init__(
            "Large blob write was not confirmed; re-read the array before "
            f"retrying (caused by {cause!r})"
        )


@dataclass(frozen=True)
class BlobBaseline:
    """An immutable snapshot of a Large Blobs array.

    Captures both the decoded entries and the exact serialized bytes (including
    the trailing checksum) as read from the authenticator. The serialized bytes
    are used to detect any concurrent modification, while the entries are the
    data a managed update operates on.

    :ivar entries: The CBOR decoded list of Large Blobs.
    :ivar raw: The exact bytes returned by the authenticator, checksum included.
    """

    entries: Sequence[Mapping[int, Any]]
    raw: bytes


def _compress(data):
    o = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    return o.compress(data) + o.flush()


def _decompress(data):
    o = zlib.decompressobj(wbits=-zlib.MAX_WBITS)
    return o.decompress(data) + o.flush()


def _lb_ad(orig_size):
    return b"blob" + struct.pack("<Q", orig_size)


def _lb_pack(key, data):
    orig_size = len(data)
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)

    ciphertext = aesgcm.encrypt(nonce, _compress(data), _lb_ad(orig_size))

    return {
        1: ciphertext,
        2: nonce,
        3: orig_size,
    }


def _lb_unpack(key, entry):
    try:
        ciphertext = entry[1]
        nonce = entry[2]
        orig_size = entry[3]
        aesgcm = AESGCM(key)
        compressed = aesgcm.decrypt(nonce, ciphertext, _lb_ad(orig_size))
        return compressed, orig_size
    except (TypeError, IndexError, KeyError):
        raise ValueError("Invalid entry")
    except InvalidTag:
        raise ValueError("Wrong key")


class LargeBlobs:
    """Implementation of the CTAP2.1 Large Blobs API.

    Getting a largeBlobKey for a credential is done via the LargeBlobKey extension.

    :param ctap: An instance of a CTAP2 object.
    :param pin_uv_protocol: An instance of a PinUvAuthProtocol.
    :param pin_uv_token: A valid PIN/UV Auth Token for the current CTAP session.
    """

    @staticmethod
    def is_supported(info: Info) -> bool:
        return info.options.get("largeBlobs") is True

    def __init__(
        self,
        ctap: Ctap2,
        pin_uv_protocol: PinProtocol | None = None,
        pin_uv_token: bytes | None = None,
    ):
        if not self.is_supported(ctap.info):
            raise ValueError("Authenticator does not support LargeBlobs")

        self.ctap = ctap
        self.max_fragment_length = self.ctap.info.max_msg_size - 64
        self.pin_uv = (
            _PinUv(pin_uv_protocol, pin_uv_token)
            if pin_uv_protocol and pin_uv_token
            else None
        )

    def read_baseline(self) -> BlobBaseline:
        """Reads the Large Blobs array and captures it as a baseline.

        The returned baseline holds both the decoded entries and the exact
        serialized bytes read from the authenticator, and is meant to be passed
        back to :func:`update_blob` for an optimistic read-modify-write.

        :return: A snapshot of the current Large Blobs array.
        """
        offset = 0
        buf = b""
        while True:
            fragment = self.ctap.large_blobs(offset, get=self.max_fragment_length)[1]
            buf += fragment
            if len(fragment) < self.max_fragment_length:
                break
            offset += self.max_fragment_length

        data, check = buf[:-16], buf[-16:]
        if check != sha256(data)[:-16]:
            entries: Sequence[Mapping[int, Any]] = []
        else:
            entries = cast(Sequence[Mapping[int, Any]], cbor.decode(data))
        return BlobBaseline(entries=entries, raw=buf)

    def read_blob_array(self) -> Sequence[Mapping[int, Any]]:
        """Gets the entire contents of the Large Blobs array.

        :return: The CBOR decoded list of Large Blobs.
        """
        return self.read_baseline().entries

    def _verify_baseline(self, baseline: BlobBaseline) -> None:
        """Ensures the array on the device still matches the given baseline."""
        current = self.read_baseline()
        if current.raw != baseline.raw:
            raise BaselineInvalidError(
                "The Large Blobs array changed since the baseline was read"
            )

    def write_blob_array(self, blob_array: Sequence[Mapping[int, Any]]) -> None:
        """Writes the entire Large Blobs array.

        The array is sent in one or more fragments. If a write spanning multiple
        fragments fails while the final fragment is being sent, an
        :class:`UnconfirmedWriteError` is raised, since the resulting state of
        the array cannot be determined and must be re-read before any retry.
        A failure on the first (or only) fragment is propagated unchanged, as no
        prior fragment of this write could have modified the stored array.

        :param blob_array: A list to write to the Authenticator.
        """
        if not isinstance(blob_array, list):
            raise TypeError("large-blob array must be a list")

        data = cbor.encode(blob_array)
        data += sha256(data)[:16]
        offset = 0
        size = len(data)

        while offset < size:
            ln = min(size - offset, self.max_fragment_length)
            _set = data[offset : offset + ln]

            if self.pin_uv:
                msg = (
                    b"\xff" * 32
                    + b"\x0c\x00"
                    + struct.pack("<I", offset)
                    + sha256(_set)
                )
                pin_uv_protocol = self.pin_uv.protocol.VERSION
                pin_uv_param = self.pin_uv.protocol.authenticate(self.pin_uv.token, msg)
            else:
                pin_uv_param = None
                pin_uv_protocol = None

            try:
                self.ctap.large_blobs(
                    offset,
                    set=_set,
                    length=size if offset == 0 else None,
                    pin_uv_protocol=pin_uv_protocol,
                    pin_uv_param=pin_uv_param,
                )
            except CtapError as e:
                if offset > 0:
                    # An earlier fragment was already accepted, so we cannot
                    # tell whether the array was committed or not.
                    raise UnconfirmedWriteError(e) from e
                raise

            offset += ln

    def _build_entries(
        self,
        baseline: BlobBaseline,
        large_blob_key: bytes,
        data: bytes | None,
    ) -> tuple[list[Mapping[int, Any]], bool]:
        """Replaces or removes the entries belonging to one credential.

        Entries that cannot be decrypted with the given key (i.e. those owned by
        other credentials) are preserved verbatim. Returns the new entry list
        along with whether it differs from what the baseline held.
        """
        modified = data is not None
        entries = []

        for entry in baseline.entries:
            try:
                _lb_unpack(large_blob_key, entry)
                modified = True
            except ValueError:
                entries.append(entry)

        if data is not None:
            entries.append(_lb_pack(large_blob_key, data))

        return entries, modified

    def get_blob(self, large_blob_key: bytes) -> bytes | None:
        """Gets the Large Blob stored for a single credential.

        :param large_blob_key: The largeBlobKey for the credential, or None.
        :returns: The decrypted and deflated value stored for the credential.
        """
        for entry in self.read_blob_array():
            try:
                compressed, orig_size = _lb_unpack(large_blob_key, entry)
                decompressed = _decompress(compressed)
                if len(decompressed) == orig_size:
                    return decompressed
            except (ValueError, zlib.error):
                continue
        return None

    def put_blob(self, large_blob_key: bytes, data: bytes | None) -> None:
        """Stores a Large Blob for a single credential.

        Any existing entries for the same credential will be replaced.

        :param large_blob_key: The largeBlobKey for the credential.
        :param data: The data to compress, encrypt and store.
        """
        baseline = self.read_baseline()
        entries, modified = self._build_entries(baseline, large_blob_key, data)
        if modified:
            self.write_blob_array(entries)

    def update_blob(
        self,
        baseline: BlobBaseline,
        large_blob_key: bytes,
        data: bytes | None,
    ) -> None:
        """Applies a managed update to a single credential's Large Blob.

        This is an optimistic read-modify-write that only touches the entries
        belonging to ``large_blob_key``; entries belonging to other credentials
        are carried over untouched. Before writing, the baseline is re-checked
        against the authenticator so that a concurrent write or a device
        reconnect which changed the array is detected instead of silently
        overwritten.

        :param baseline: A baseline previously returned by
            :func:`read_baseline`.
        :param large_blob_key: The largeBlobKey for the managed credential.
        :param data: The data to store, or None to remove the credential's
            entries.
        :raises BaselineInvalidError: The array changed after ``baseline`` was
            read; nothing was written and the caller should re-read and retry.
        :raises UnconfirmedWriteError: The final write fragment could not be
            confirmed; the array state is unknown and must be re-read before
            deciding whether to retry.
        """
        self._verify_baseline(baseline)
        entries, modified = self._build_entries(baseline, large_blob_key, data)
        if modified:
            self.write_blob_array(entries)

    def delete_blob(self, large_blob_key: bytes) -> None:
        """Deletes any Large Blob(s) stored for a single credential.

        :param large_blob_key: The largeBlobKey for the credential.
        """
        self.put_blob(large_blob_key, None)
