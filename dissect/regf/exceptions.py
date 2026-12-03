from __future__ import annotations


class Error(Exception):
    pass


class RegistryKeyNotFoundError(Error):
    pass


class RegistryValueNotFoundError(Error):
    pass


class GrantRevokedError(Error):
    """Raised when a registry grant has been revoked but is still used."""
