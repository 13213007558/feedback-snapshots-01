import gzip
import hashlib
import hmac
import logging
import pickle
import struct
import zlib

from huey.exceptions import ConfigurationError
from huey.exceptions import SerializationFormatError
from huey.exceptions import UnsupportedSerializerVersion
from huey.utils import encode


logger = logging.getLogger('huey.serializer')


# Wire format versions. The plain Serializer writes/reads the legacy
# (unframed) payload format, which is version 1. VersionedSerializer frames
# its payload in a versioned envelope (version 2 and onwards).
ENVELOPE_FORMAT_VERSION = 2
ENVELOPE_MAGIC = b'HUEYFMT'
ENVELOPE_HEADER_SIZE = len(ENVELOPE_MAGIC) + 1  # magic + one version byte


def is_compressed(data):
    return data and (data[0] == 0x1f or data[0] == 0x78)


def is_envelope(data):
    """Return True if ``data`` begins with the versioned-envelope magic."""
    return bool(data) and data[:len(ENVELOPE_MAGIC)] == ENVELOPE_MAGIC


def pack_envelope(version, payload):
    """Frame an already-serialized ``payload`` with a format version."""
    if not 0 <= version <= 0xff:
        raise ValueError('envelope version must fit in a byte, got %r' % version)
    return ENVELOPE_MAGIC + struct.pack('>B', version) + payload


def unpack_envelope(data):
    """
    Unframe a versioned envelope, returning ``(version, payload)``. Raises
    :class:`~huey.exceptions.SerializationFormatError` if the data is not a
    well-formed envelope.
    """
    if not is_envelope(data):
        raise SerializationFormatError('data is not a versioned Huey envelope')
    if len(data) < ENVELOPE_HEADER_SIZE:
        raise SerializationFormatError('truncated Huey envelope header')
    version = data[len(ENVELOPE_MAGIC)]
    return version, data[ENVELOPE_HEADER_SIZE:]


def peek_envelope_version(data):
    """
    Return the envelope format version for framed data, or ``None`` for a
    bare legacy payload. A truncated envelope header raises
    :class:`~huey.exceptions.SerializationFormatError`.
    """
    if not is_envelope(data):
        return None
    if len(data) < ENVELOPE_HEADER_SIZE:
        raise SerializationFormatError('truncated Huey envelope header')
    return data[len(ENVELOPE_MAGIC)]


class Serializer(object):
    def __init__(self, compression=False, compression_level=6, use_zlib=False,
                 pickle_protocol=pickle.HIGHEST_PROTOCOL):
        self.comp = compression
        self.comp_level = compression_level
        self.use_zlib = use_zlib
        self.pickle_protocol = pickle_protocol or pickle.HIGHEST_PROTOCOL

    def _serialize(self, data):
        return pickle.dumps(data, self.pickle_protocol)

    def _deserialize(self, data):
        return pickle.loads(data)

    def serialize(self, data):
        data = self._serialize(data)
        if self.comp:
            if self.use_zlib:
                data = zlib.compress(data, self.comp_level)
            else:
                data = gzip.compress(data, self.comp_level)
        return data

    def deserialize(self, data):
        if self.comp:
            if not is_compressed(data):
                logger.warning('compression enabled but message data does not '
                               'appear to be compressed.')
            elif self.use_zlib:
                data = zlib.decompress(data)
            else:
                data = gzip.decompress(data)
        return self._deserialize(data)


def constant_time_compare(s1, s2):
    return hmac.compare_digest(s1, s2)


class SignedSerializer(Serializer):
    def __init__(self, secret=None, salt='huey', **kwargs):
        super(SignedSerializer, self).__init__(**kwargs)
        if not secret or not salt:
            raise ConfigurationError('The secret and salt parameters are '
                                     'required by %r' % type(self))
        self.secret = encode(secret)
        self.salt = encode(salt)
        self.separator = b':'
        self._key = hashlib.sha1(self.salt + self.secret).digest()

    def _signature(self, message):
        signature = hmac.new(self._key, msg=message, digestmod=hashlib.sha1)
        return signature.hexdigest().encode('utf8')

    def _sign(self, message):
        return message + self.separator + self._signature(message)

    def _unsign(self, signed):
        if self.separator not in signed:
            raise ValueError('Separator "%s" not found' % self.separator)

        msg, sig = signed.rsplit(self.separator, 1)
        if constant_time_compare(sig, self._signature(msg)):
            return msg

        raise ValueError('Signature "%s" mismatch!' % sig)

    def _serialize(self, message):
        data = super(SignedSerializer, self)._serialize(message)
        return self._sign(data)

    def _deserialize(self, data):
        return super(SignedSerializer, self)._deserialize(self._unsign(data))


class VersionedSerializer(Serializer):
    """
    Serializer that wraps every payload in a versioned envelope.

    The envelope header (magic + format version) is written *outside* the
    legacy serialization pipeline, so the format can be detected on the raw
    stored bytes even when the inner payload is compressed. The inner codec
    is a regular :class:`Serializer` (the "old serialization configuration"),
    which means an upgraded worker can still read bare legacy payloads via
    :meth:`deserialize_any` while new producers write framed v2 records.

    The time-based compatibility window for bare legacy records is enforced
    by :class:`huey.compat.MigrationPolicy` at the Huey claim boundary, not
    here, so that operations can inspect and report on records before they
    are decoded.
    """
    format_version = ENVELOPE_FORMAT_VERSION

    def __init__(self, compression=False, compression_level=6, use_zlib=False,
                 pickle_protocol=pickle.HIGHEST_PROTOCOL, legacy_serializer=None,
                 format_version=ENVELOPE_FORMAT_VERSION):
        super(VersionedSerializer, self).__init__(
            compression=compression,
            compression_level=compression_level,
            use_zlib=use_zlib,
            pickle_protocol=pickle_protocol)
        self.format_version = format_version
        if legacy_serializer is None:
            legacy_serializer = Serializer(
                compression=compression,
                compression_level=compression_level,
                use_zlib=use_zlib,
                pickle_protocol=pickle_protocol)
        self.legacy = legacy_serializer

    def serialize(self, data):
        # The inner payload uses the legacy wire pipeline (pickle and any
        # compression), then the whole thing is framed with the version.
        payload = self.legacy.serialize(data)
        return pack_envelope(self.format_version, payload)

    def deserialize(self, data):
        version, payload = unpack_envelope(data)
        if version != self.format_version:
            raise UnsupportedSerializerVersion(
                version, [self.format_version])
        return self.legacy.deserialize(payload)

    def deserialize_any(self, data):
        """
        Decode either a current versioned envelope or a bare legacy payload.
        Used by the migration-aware Huey claim path.
        """
        if is_envelope(data):
            return self.deserialize(data)
        return self.legacy.deserialize(data)
