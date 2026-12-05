"""Test material generation and public certificate fingerprints.

Private keys live in process memory only: this module never writes a key to
disk and the fingerprint helpers only ever look at public certificate data.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

_RSA_PUBLIC_EXPONENT = 65537
_RSA_KEY_SIZE = 2048


@dataclass(frozen=True)
class CertificateMaterial:
    """A certificate paired with its private key.

    The private key is intentionally kept out of any rendered/exported
    representation.  Only the public certificate and its fingerprints are
    suitable for an audit trail.
    """

    common_name: str
    certificate: x509.Certificate
    private_key: rsa.RSAPrivateKey

    @property
    def public_certificate_pem(self) -> bytes:
        return self.certificate.public_bytes(serialization.Encoding.PEM)

    @property
    def sha256_fingerprint(self) -> str:
        """SHA-256 fingerprint as colon separated upper case hex."""
        digest = self.certificate.fingerprint(hashes.SHA256())
        return ":".join(f"{byte:02X}" for byte in digest)

    @property
    def sha1_fingerprint(self) -> str:
        digest = self.certificate.fingerprint(hashes.SHA1())
        return ":".join(f"{byte:02X}" for byte in digest)

    @property
    def serial_number(self) -> int:
        return self.certificate.serial_number

    def public_record(self) -> dict[str, object]:
        """Return a JSON-serialisable record containing public data only."""
        certificate = self.certificate
        return {
            "common_name": self.common_name,
            "serial_number": self.serial_number,
            "sha256_fingerprint": self.sha256_fingerprint,
            "sha1_fingerprint": self.sha1_fingerprint,
            "not_valid_before": certificate.not_valid_before_utc.isoformat(),
            "not_valid_after": certificate.not_valid_after_utc.isoformat(),
            "public_certificate_pem": self.public_certificate_pem.decode(
                "ascii"
            ),
        }


def generate_material(
    common_name: str,
    *,
    not_valid_before: datetime.datetime | None = None,
    not_valid_after: datetime.datetime | None = None,
) -> CertificateMaterial:
    """Generate a fresh self-signed RSA certificate and matching key."""
    private_key = rsa.generate_private_key(
        public_exponent=_RSA_PUBLIC_EXPONENT, key_size=_RSA_KEY_SIZE
    )
    subject = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
    )
    if not_valid_before is None:
        not_valid_before = datetime.datetime.now(datetime.timezone.utc)
    if not_valid_after is None:
        not_valid_after = not_valid_before + datetime.timedelta(days=365)

    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .not_valid_before(not_valid_before)
        .not_valid_after(not_valid_after)
        .serial_number(x509.random_serial_number())
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True
        )
        .sign(private_key, hashes.SHA256())
    )
    return CertificateMaterial(common_name, certificate, private_key)


def certificate_sha256_fingerprint(
    certificate: x509.Certificate,
) -> str:
    """Fingerprint of an arbitrary certificate object."""
    digest = certificate.fingerprint(hashes.SHA256())
    return ":".join(f"{byte:02X}" for byte in digest)
