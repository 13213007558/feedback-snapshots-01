"""Signer interface"""

from __future__ import annotations

import logging
from abc import ABCMeta, abstractmethod
from collections.abc import Callable, Mapping
from typing import Any, cast

from securesystemslib.exceptions import SignerPreflightError
from securesystemslib.signer._key import Key
from securesystemslib.signer._preflight import (
    SignerPreflight,
    check_configuration,
    format_errors,
    validate_preflight,
)
from securesystemslib.signer._signature import Signature

logger = logging.getLogger(__name__)

# NOTE Signer dispatch table is defined here so it's usable by Signer,
# but is populated in __init__.py (and can be appended by users).
SIGNER_FOR_URI_SCHEME: dict[str, type] = {}
"""Signer dispatch table for ``Signer.from_priv_key()``

See ``securesystemslib.signer.SIGNER_FOR_URI_SCHEME`` for default URI schemes,
and how to register custom implementations.
"""

# SecretsHandler is a function the calling code can provide to Signer:
# SecretsHandler will be called if Signer needs additional secrets.
# The argument is the name of the secret ("PIN", "passphrase", etc).
# Return value is the secret string.
SecretsHandler = Callable[[str], str]


def _config_field_errors(config: Mapping[str, Any], public_key: Key) -> dict[str, str]:
    """Validate required and identity fields of a configuration mapping."""
    errors: dict[str, str] = {}
    for name in ("uri", "provider"):
        value = config.get(name)
        if value is None:
            errors[name] = f"missing required field {name!r}"
        elif not isinstance(value, str) or not value:
            errors[name] = f"field {name!r} must be a non-empty string"

    keyid = config.get("keyid", config.get("identity"))
    if keyid is not None:
        if not isinstance(keyid, str) or not keyid:
            errors["keyid"] = "field 'keyid' must be a non-empty string"
        elif getattr(public_key, "keyid", None) != keyid:
            errors["keyid"] = (
                f"configuration approves key {keyid!r} but the registered "
                f"public key identity is {getattr(public_key, 'keyid', None)!r}"
            )

    return errors


def _provider_module_errors(
    config: Mapping[str, Any], signer_cls: Any
) -> dict[str, str]:
    """Validate the optional provider module constraint."""
    provider_module = config.get("provider_module")
    if provider_module is None:
        return {}

    if not isinstance(provider_module, str) or not provider_module:
        return {"provider_module": "field 'provider_module' must be a non-empty string"}

    actual = getattr(signer_cls, "__module__", "")
    if provider_module == actual:
        return {}

    return {
        "provider_module": (
            f"configuration expects provider module {provider_module!r} but "
            f"the URI scheme resolves to {actual!r}"
        )
    }


class Signer(metaclass=ABCMeta):
    """Signer interface that supports multiple signing implementations.

    Usage example::

        signer = Signer.from_priv_key_uri(uri, pub_key)
        sig = signer.sign(b"data")

    To verify a configuration without creating a signer (and without any
    provider calls), run a preflight check first::

        check = Signer.preflight(uri, pub_key)
        # ... possibly inspect check.checks and check.unverified ...
        signer = Signer.from_priv_key_uri(uri, pub_key, preflight=check)

    ``from_priv_key_uri()`` raises
    :class:`~securesystemslib.exceptions.SignerConfigChangedError` if the
    configuration changed between the preflight and signer creation.

    Note that signer implementations may raise errors (during both
    ``Signer.from_priv_key_uri()`` and ``Signer.sign()``) that are not
    documented here: examples could include network errors or file read errors.
    Applications should use generic try-except here if unexpected raises are
    not an option.

    See ``SIGNER_FOR_URI_SCHEME`` for supported private key URI schemes.

    Interactive applications may also define a secrets handler that allows
    asking for user secrets if they are needed::

        from getpass import getpass

        def sec_handler(secret_name:str) -> str:
            return getpass(f"Enter {secret_name}: ")

        signer = Signer.from_priv_key_uri(uri, pub_key, sec_handler)

    Applications can provide their own Signer and Key implementations::

        from securesystemslib.signer import Signer, SIGNER_FOR_URI_SCHEME
        from mylib import MySigner

        SIGNER_FOR_URI_SCHEME[MySigner.MY_SCHEME] = MySigner

    This way the application code using signer API continues to work with
    default signers but now also uses the custom signer when the proper URI is
    used.
    """

    @abstractmethod
    def sign(self, payload: bytes) -> Signature:
        """Signs a given payload by the key assigned to the Signer instance.

        Arguments:
            payload: The bytes to be signed.

        Returns:
            Returns a "Signature" class instance.
        """
        raise NotImplementedError  # pragma: no cover

    @classmethod
    def preflight(
        cls,
        config: str | Mapping[str, Any],
        public_key: Key,
        provider: str | None = None,
        project: str | None = None,
    ) -> SignerPreflight:
        """Check a signer configuration without contacting the provider.

        The check resolves the private key URI scheme to a registered Signer
        implementation, verifies that the URI and approved public key identity
        belong together, and reports which facts cannot be confirmed offline.
        No provider is instantiated and no network or credential access occurs.

        Args:
            config: Private key URI, or a mapping with ``uri`` and ``provider``
                keys (plus optional ``project`` and ``keyid``). The mapping
                form is the natural input for service configuration files and
                is handled the same way as :meth:`preflight_from_config`.
            public_key: Public key approved for this signer configuration.
            provider: Provider name. Overrides the mapping value when both are
                given. Must match the provider selected by the URI scheme.
            project: Approved project for providers whose URI carries project
                information (for example GCP KMS resource names). Overrides the
                mapping value when both are given.

        Returns:
            SignerPreflight: Bound result that can be passed to
            :meth:`from_priv_key_uri`.

        Raises:
            SignerPreflightError: The configuration is incomplete or
                inconsistent. ``errors`` maps failed fields to messages.
        """
        if isinstance(config, Mapping):
            if provider is None:
                provider = config.get("provider")
            if project is None:
                project = config.get("project")
            priv_key_uri = config.get("uri")
        else:
            priv_key_uri = config

        errors: dict[str, str] = {}
        if isinstance(config, Mapping):
            errors.update(_config_field_errors(config, public_key))

        try:
            signer_cls = cls._signer_for_scheme(priv_key_uri)
        except ValueError as e:
            errors.setdefault("uri", str(e))
            signer_cls = None
        else:
            if isinstance(config, Mapping):
                errors.update(_provider_module_errors(config, signer_cls))

        if errors:
            raise SignerPreflightError(format_errors(errors), errors)

        # The checks above guarantee these values; cast keeps mypy satisfied
        # without a runtime assert (which bandit flags).
        return check_configuration(
            cast(str, priv_key_uri),
            public_key,
            provider,
            project,
            cast(type, signer_cls),
        )

    @classmethod
    def preflight_from_config(
        cls,
        config: Mapping[str, Any],
        public_key: Key,
    ) -> SignerPreflight:
        """Check a mapping-shaped signer configuration without provider calls.

        Required keys: ``uri`` and ``provider``. Optional keys: ``project``,
        ``keyid``/``identity`` and ``provider_module``. ``keyid`` (or its
        ``identity`` alias), when present, must equal the public key identity.
        ``provider_module``, when present, must equal the module of the
        provider selected by the URI scheme, so that two classes with the same
        short name in different modules are not confused. Unknown keys are
        ignored so that a service can keep its own configuration metadata
        alongside these fields.

        Args:
            config: Signer configuration mapping.
            public_key: Public key approved for this signer configuration.

        Returns:
            SignerPreflight: Bound result that can be passed to
            :meth:`from_priv_key_uri`.

        Raises:
            SignerPreflightError: The configuration is incomplete or
                inconsistent. ``errors`` maps failed fields to messages.
        """
        if not isinstance(config, Mapping):
            raise SignerPreflightError(
                "Signer preflight failed: config: configuration must be a mapping",
                {"config": "configuration must be a mapping"},
            )

        errors = _config_field_errors(config, public_key)
        if errors:
            raise SignerPreflightError(format_errors(errors), errors)

        return cls.preflight(
            config["uri"],
            public_key,
            config["provider"],
            config.get("project"),
        )

    @staticmethod
    def _signer_for_scheme(priv_key_uri: Any) -> type:
        """Return the Signer implementation for a private key URI.

        Raises:
            ValueError: The URI has no scheme or the scheme is not registered.
        """
        if not isinstance(priv_key_uri, str) or not priv_key_uri:
            raise ValueError("Private key URI must be a non-empty string")
        if ":" not in priv_key_uri:
            raise ValueError("Private key URI must include a scheme")

        scheme, _, _ = priv_key_uri.partition(":")
        if scheme not in SIGNER_FOR_URI_SCHEME:
            raise ValueError(f"Unsupported private key scheme {scheme}")

        return SIGNER_FOR_URI_SCHEME[scheme]

    @classmethod
    @abstractmethod
    def from_priv_key_uri(
        cls,
        priv_key_uri: str,
        public_key: Key,
        secrets_handler: SecretsHandler | None = None,
        preflight: SignerPreflight | None = None,
    ) -> Signer:
        """Factory constructor for a given private key URI

        Returns a specific Signer instance based on the private key URI and the
        supported uri schemes listed in ``SIGNER_FOR_URI_SCHEME``.

        Args:
            priv_key_uri: URI that identifies the private key
            public_key: Key that is the public portion of this private key
            secrets_handler: Optional function that may be called if the
                signer needs additional secrets (like a PIN or passphrase).
                secrets_handler should return the requested secret string.
            preflight: Optional :class:`SignerPreflight` created for this
                configuration. If given, the signer is only created when the
                configuration still matches the preflight result.

        Raises:
            SignerConfigChangedError: The configuration changed after preflight.
            ValueError: Incorrect arguments
            Other Signer-specific errors: These could include OSErrors for
                reading files or network errors for connecting to a KMS.
        """
        signer = cls._signer_for_scheme(priv_key_uri)
        validate_preflight(preflight, priv_key_uri, public_key, signer)

        return signer.from_priv_key_uri(priv_key_uri, public_key, secrets_handler)  # type: ignore

    @property
    @abstractmethod
    def public_key(self) -> Key:
        """
        Returns:
            Public key the signer is based off.
        """
        raise NotImplementedError
