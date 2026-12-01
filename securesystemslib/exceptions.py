"""
<Program Name>
  exceptions.py

<Author>
  Geremy Condra
  Vladimir Diaz <vladimir.v.diaz@gmail.com>

<Started>
  VD: April 4, 2012 Revision.

<Copyright>
  See LICENSE for licensing information.

<Purpose>
  Define exceptions.  The names chosen for exception classes should end in
  'Error' (except where there is a good reason not to).
"""


class Error(Exception):
    """Indicate a generic error."""


class FormatError(Error):
    """Indicate an error while validating an object's format."""


class UnsupportedAlgorithmError(Error):
    """Indicate an error while trying to identify a user-specified algorithm."""


class UnsupportedLibraryError(Error):
    """Indicate that a supported library could not be located or imported."""


class KeyMismatchError(ValueError):
    """Indicate that a private key does not match the expected public key."""


class SignerPreflightError(Error, ValueError):
    """Indicate that a signer configuration failed offline preflight checks.

    Attributes:
        errors: Individual problems found. The mapping may be empty when the
            configuration as a whole is unusable (for example a non-mapping
            configuration).
    """

    def __init__(
        self,
        message: str,
        errors: dict[str, str] | None = None,
    ):
        super().__init__(message)
        self.errors = errors or {}


class SignerConfigChangedError(SignerPreflightError):
    """Indicate that a configuration changed after a successful preflight."""


class StorageError(Error):
    """Indicate an error occured during interaction with an abstracted storage
    backend."""


class UnverifiedSignatureError(Error):
    """Signature could not be verified: either signature was incorrect or
    something failed during process (see VerificationError)"""


class VerificationError(UnverifiedSignatureError):
    """Signature could not be verified because something failed in the process"""
