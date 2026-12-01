"""Offline preflight checks for signer configurations."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib import parse

from securesystemslib.exceptions import (
    SignerConfigChangedError,
    SignerPreflightError,
)
from securesystemslib.formats import encode_canonical
from securesystemslib.signer._key import Key

# URI query parameters that are understood without contacting a provider.
# ``identity`` is an accepted alias for ``keyid``: it is the field name used by
# Sigstore keys and by some service configurations.
_URI_IDENTITY_PARAMS = ("keyid", "identity")
_URI_PROJECT_PARAM = "project"
_URI_PROJECT_PARAMS = ("project", "gcp_project")

# Matches GCP-style resource names: projects/<project>/locations/...
_PROJECT_IN_PATH = re.compile(r"(?:^|/)projects/([^/]+)")


def provider_name(signer_cls: type) -> str:
    """Return the short, human readable name of a Signer implementation."""
    return getattr(signer_cls, "__name__", str(signer_cls))


def provider_identity(signer_cls: type) -> str:
    """Return a stable identity for a Signer implementation.

    Module and qualified name are used instead of just the class name so that
    two different classes with the same ``__name__`` do not compare equal.
    """
    module = getattr(signer_cls, "__module__", "")
    qualname = getattr(signer_cls, "__qualname__", provider_name(signer_cls))
    return f"{module}.{qualname}"


def _scheme_of(uri: str) -> str:
    return uri.partition(":")[0]


def _collect_uri_value(values: dict[str, str], name: str, value: str) -> str | None:
    """Record a URI parameter and return an error on conflicting values."""
    if not value:
        return None

    previous = values.get(name)
    if previous is not None and previous != value:
        return (
            f"URI contains conflicting {name!r} values " f"{previous!r} and {value!r}"
        )

    values[name] = value
    return None


def _uri_properties(uri: str) -> tuple[dict[str, str], str | None]:
    """Extract locally checkable properties from a private key URI.

    Returns the properties and an optional error string. No provider is
    contacted: only the URI string itself is parsed.
    """
    parsed = parse.urlparse(uri)
    properties: dict[str, str] = {}

    match = _PROJECT_IN_PATH.search(parse.unquote(parsed.path))
    if match:
        properties[_URI_PROJECT_PARAM] = match.group(1)

    identity_names = {*_URI_IDENTITY_PARAMS}
    project_names = {*_URI_PROJECT_PARAMS}
    for name, value in parse.parse_qsl(parsed.query, keep_blank_values=False):
        if name in identity_names:
            key = "keyid"
        elif name in project_names:
            key = _URI_PROJECT_PARAM
        else:
            continue

        error = _collect_uri_value(properties, key, value)
        if error:
            return {}, error

    return properties, None


def compute_config_digest(
    priv_key_uri: str,
    public_key: Key,
    signer_cls: type,
) -> str:
    """Return a digest that binds a preflight result to one configuration.

    The digest covers the exact private key URI, the serialized public key,
    the public key identity, the URI scheme and the selected Signer
    implementation. A change in any of these values makes an earlier preflight
    result stale.
    """
    try:
        key_dict = public_key.to_dict()
    except Exception as e:  # report any serialization failure
        raise SignerPreflightError(
            f"Signer preflight failed: public_key: cannot serialize public key: {e}",
            {"public_key": f"cannot serialize public key: {e}"},
        ) from e

    data: dict[str, Any] = {
        "uri": priv_key_uri,
        "provider": provider_identity(signer_cls),
        "scheme": _scheme_of(priv_key_uri),
        "keyid": public_key.keyid,
        "key": key_dict,
    }
    canonical = encode_canonical(data)
    if not isinstance(canonical, str):
        raise SignerPreflightError(
            "Signer preflight failed: public_key: cannot serialize signer "
            "configuration"
        )

    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def validate_preflight(
    preflight: SignerPreflight | None,
    priv_key_uri: str,
    public_key: Key,
    signer_cls: type,
) -> None:
    """Validate an optional preflight result before creating a signer.

    Provider implementations call this from their own
    ``from_priv_key_uri()`` so that a result cannot be reused for a different
    configuration even when the provider factory is called directly instead of
    through :meth:`Signer.from_priv_key_uri`.

    Raises:
        TypeError: ``preflight`` is not a ``SignerPreflight``.
        SignerConfigChangedError: The configuration does not match.
    """
    if preflight is None:
        return

    if not isinstance(preflight, SignerPreflight):
        raise TypeError("preflight must be a SignerPreflight instance")

    preflight.assert_current(priv_key_uri, public_key, signer_cls)


@dataclass(frozen=True, eq=False)
class SignerPreflight:
    """Result of an offline check of one signer configuration.

    A ``SignerPreflight`` is created by :meth:`Signer.preflight` or
    :meth:`Signer.preflight_from_config` and can be passed to
    :meth:`Signer.from_priv_key_uri` when the signer is actually created.
    The result is bound to the exact configuration it was created for: if the
    URI, the public key, its identity or the selected provider changes between
    preflight and signer creation, ``Signer.from_priv_key_uri()`` raises
    :class:`~securesystemslib.exceptions.SignerConfigChangedError` instead of
    creating a signer.

    Preflight itself makes no provider calls. Facts that require contacting
    the provider are reported in ``unverified``.

    Args:
        uri: Private key URI that was checked.
        public_key: Public key that was checked.
        provider: Human readable name of the selected Signer implementation.
        scheme: URI scheme that selected the provider.
        keyid: Public key identity that was checked.
        config_digest: Digest binding this result to the checked configuration.
        provider_module: Module of the selected Signer implementation.
        checks: Human-readable checks that were completed locally.
        unverified: Human-readable facts that cannot be confirmed without
            contacting the provider.
        properties: Provider-specific claims extracted from the URI without
            network access (for example ``{"project": "..."}``).
    """

    uri: str
    public_key: Key
    provider: str
    scheme: str
    keyid: str
    config_digest: str
    provider_module: str = ""
    checks: tuple[str, ...] = ()
    unverified: tuple[str, ...] = ()
    properties: dict[str, str] = field(default_factory=dict)

    def matches(
        self,
        priv_key_uri: str,
        public_key: Key,
        signer_cls: type,
    ) -> bool:
        """Return whether this result still describes the given configuration."""
        try:
            digest = compute_config_digest(priv_key_uri, public_key, signer_cls)
        except SignerPreflightError:
            return False

        return self.config_digest == digest

    def assert_current(
        self,
        priv_key_uri: str,
        public_key: Key,
        signer_cls: type,
    ) -> None:
        """Raise if this result no longer describes the given configuration.

        Raises:
            SignerConfigChangedError: The configuration changed after preflight,
                or the URI scheme now resolves to a different provider.
        """
        if self.matches(priv_key_uri, public_key, signer_cls):
            return

        current_provider = provider_name(signer_cls)
        current_scheme = _scheme_of(priv_key_uri)
        changed: list[str] = []
        if self.uri != priv_key_uri:
            changed.append("private key URI")
        if self.keyid != public_key.keyid:
            changed.append(
                f"public key identity ({self.keyid!r} -> {public_key.keyid!r})"
            )
        if self.provider != current_provider:
            changed.append(f"provider ({self.provider!r} -> {current_provider!r})")
        if self.scheme != current_scheme:
            changed.append(f"provider scheme ({self.scheme!r} -> {current_scheme!r})")

        if not changed:
            changed.append("public key material or signer configuration")

        raise SignerConfigChangedError(
            "Signer configuration changed since preflight; run "
            "Signer.preflight() again: " + ", ".join(changed)
        )


def check_configuration(
    priv_key_uri: str,
    public_key: Key,
    provider: str | None,
    project: str | None,
    signer_cls: type,
) -> SignerPreflight:
    """Run offline checks and return a bound preflight result.

    The caller is responsible for resolving the URI scheme to ``signer_cls``;
    this function only inspects the already resolved configuration. It never
    instantiates or calls the provider.

    Raises:
        SignerPreflightError: The configuration is inconsistent or incomplete.
            ``errors`` maps failed field names to human-readable messages.
    """
    name = provider_name(signer_cls)
    scheme = _scheme_of(priv_key_uri)

    errors: dict[str, str] = {}
    errors.update(_configuration_errors(priv_key_uri, public_key, provider, project))
    errors.update(
        _uri_binding_errors(priv_key_uri, public_key, signer_cls, provider, project)
    )

    if errors:
        raise SignerPreflightError(format_errors(errors), errors)

    properties, _ = _uri_properties(priv_key_uri)
    uri_keyid = properties.get("keyid")
    uri_project = properties.get(_URI_PROJECT_PARAM)

    checks = [
        f"URI scheme {scheme!r} resolves to provider {name}",
        f"public key identity {public_key.keyid!r} is present",
    ]
    unverified = [
        f"provider-side key material for {priv_key_uri!r} was not fetched",
        "provider availability and credentials were not tested",
    ]

    if uri_keyid is not None:
        checks.append("URI keyid matches the public key identity")
    else:
        unverified.append(
            "URI does not name a keyid: binding of the URI to public key "
            f"{public_key.keyid!r} cannot be confirmed offline"
        )

    if uri_project is not None and project is not None:
        checks.append("URI project matches the approved project")
    elif uri_project is not None:
        checks.append(f"URI declares project {uri_project!r} (not approved here)")
    elif project is not None:
        unverified.append(
            f"URI does not identify a project: approved project {project!r} "
            "cannot be confirmed offline"
        )

    return SignerPreflight(
        uri=priv_key_uri,
        public_key=public_key,
        provider=name,
        scheme=scheme,
        keyid=public_key.keyid,
        config_digest=compute_config_digest(priv_key_uri, public_key, signer_cls),
        provider_module=str(getattr(signer_cls, "__module__", "")),
        checks=tuple(checks),
        unverified=tuple(unverified),
        properties=dict(properties),
    )


def _configuration_errors(
    priv_key_uri: Any,
    public_key: Any,
    provider: Any,
    project: Any,
) -> dict[str, str]:
    """Return errors for the configuration fields themselves.

    Arguments are deliberately untyped: this helper is the runtime validation
    boundary and must handle values of any type.
    """
    errors: dict[str, str] = {}

    if not isinstance(priv_key_uri, str) or not priv_key_uri:
        errors["uri"] = "private key URI must be a non-empty string"
    elif not _scheme_of(priv_key_uri):
        errors["uri"] = "private key URI must include a scheme"

    if not isinstance(public_key, Key):
        errors["public_key"] = "public key must be a Key instance"
    elif not isinstance(public_key.keyid, str) or not public_key.keyid:
        errors["keyid"] = "public key identity (keyid) must not be empty"

    if provider is not None and (not isinstance(provider, str) or not provider):
        errors["provider"] = "provider must be a non-empty string"

    if project is not None and not isinstance(project, str):
        errors["project"] = "approved project must be a string"
    elif project is not None and not project:
        errors["project"] = "approved project must not be empty"

    return errors


def _uri_binding_errors(
    priv_key_uri: Any,
    public_key: Any,
    signer_cls: type,
    provider: Any,
    project: Any,
) -> dict[str, str]:
    """Return errors for locally checkable URI bindings."""
    errors: dict[str, str] = {}
    scheme = _scheme_of(priv_key_uri)

    if provider is not None and isinstance(provider, str) and provider:
        allowed = {scheme, provider_name(signer_cls), provider_identity(signer_cls)}
        if provider not in allowed:
            errors["provider"] = (
                f"configured provider {provider!r} does not match URI scheme "
                f"{scheme!r} (provider {provider_name(signer_cls)})"
            )

    properties, uri_error = (
        _uri_properties(priv_key_uri) if isinstance(priv_key_uri, str) else ({}, None)
    )
    if uri_error:
        errors["uri"] = uri_error

    uri_keyid = properties.get("keyid")
    if (
        uri_keyid is not None
        and isinstance(public_key, Key)
        and public_key.keyid
        and uri_keyid != public_key.keyid
    ):
        errors["keyid"] = (
            f"URI identifies key {uri_keyid!r} but the approved public key "
            f"identity is {public_key.keyid!r}"
        )

    uri_project = properties.get(_URI_PROJECT_PARAM)
    if project is not None and uri_project is not None and project != uri_project:
        errors["project"] = (
            f"URI belongs to project {uri_project!r} but the approved project "
            f"is {project!r}"
        )

    return errors


def format_errors(errors: Mapping[str, str]) -> str:
    """Return a single human-readable message for preflight field errors."""
    return "Signer preflight failed: " + "; ".join(
        f"{field_name}: {message}" for field_name, message in errors.items()
    )
