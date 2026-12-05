"""Generate one shared local certificate/key set for all Contexts.

The two SNI sites are allowed to share the same local certificate material;
the certificate carries SAN entries for every demo name so a real client (or
an optional strict verifier) sees a matching name for each SNI.  The default
site loads the exact same PEM files through the ordinary
``use_certificate_chain_file`` / ``use_privatekey_file`` wiring.
"""

from __future__ import annotations

import datetime
import os
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

#: All DNS names embedded in the shared certificate.
SAN_NAMES: tuple[str, ...] = (
    "site-a.internal",
    "site-b.internal",
    "default.internal",
    "localhost",
)

CERT_FILENAME = "shared-cert.pem"
KEY_FILENAME = "shared-key.pem"


def default_material_dir() -> Path:
    configured = os.environ.get("SNI_ALPN_MATERIAL_DIR")
    if configured:
        return Path(configured)
    return Path(tempfile.gettempdir()) / "sni-alpn-router-materials"


def ensure_shared_material(
    directory: str | os.PathLike[str] | None = None,
    *,
    force: bool = False,
) -> tuple[Path, Path]:
    """Return ``(cert_path, key_path)``, generating a self-signed SAN cert if needed."""
    material_dir = (
        Path(directory) if directory is not None else default_material_dir()
    )
    material_dir.mkdir(parents=True, exist_ok=True)
    cert_path = material_dir / CERT_FILENAME
    key_path = material_dir / KEY_FILENAME

    if cert_path.exists() and key_path.exists() and not force:
        return cert_path, key_path

    private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=2048
    )
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "sni-alpn-router-shared")]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(name) for name in SAN_NAMES]
            ),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )

    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    try:
        key_path.chmod(0o600)
    except OSError:
        pass
    return cert_path, key_path
