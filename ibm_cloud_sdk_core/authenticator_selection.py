# coding: utf-8

# Copyright 2026 IBM All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Identity-selection provenance for IBM Cloud SDK Core clients.

An authenticator can be selected from external configuration (a credentials
file, environment variables, or VCAP services) or injected explicitly by the
application.  Each selection is summarized by an :class:`AuthenticatorSelection`
that contains only three reportable facts: the authentication mechanism, a
masked project code, and the configuration source.  Credential values are never
copied into the report.

The selection is attached to the selected authenticator and to the service
client that uses it, so later changes to the process environment cannot rewrite
the identity of an already constructed, copied, or queued request.
"""

import hashlib
from dataclasses import dataclass, field
from typing import Any, Optional

# Sources of an authenticator selection.
SOURCE_CREDENTIALS_FILE = 'credentials-file'
SOURCE_ENVIRONMENT = 'environment'
SOURCE_VCAP = 'vcap'
SOURCE_EXPLICIT = 'explicit'
SOURCE_NONE = 'none'

SELECTION_ATTRIBUTE = '_ibm_authenticator_selection'
SELECTION_REPORT_ATTRIBUTE = '_ibm_authenticator_selection_report'


def mask_project_code(service_name: Optional[str]) -> str:
    """Return a stable, non-reversible code for a service/project name.

    The same normalized service name always yields the same code, which makes
    the report checkable across clients and sources without disclosing the name
    itself.  The normalization mirrors the external-configuration lookup so
    ``ibm watson``, ``ibm-watson`` and ``ibm_watson`` describe one project.

    The code is a short digest, not an encoding: a short service name cannot be
    recovered by guessing a common suffix, and the report never contains the
    original name.  When no service name was supplied (for example an explicitly
    injected authenticator with no ``service_name``) the code is ``proj-unscoped``.
    """
    if not service_name:
        return 'proj-unscoped'
    normalized = str(service_name).strip().replace(' ', '_').replace('-', '_').upper()
    digest = hashlib.sha256(normalized.encode('utf-8')).hexdigest()[:8]
    return 'proj-{0}'.format(digest)


@dataclass(frozen=True)
class AuthenticatorSelection:
    """The result of resolving an identity for one service client.

    Attributes:
        authentication_type: The selected mechanism (or the mechanism that was
            attempted when selection did not complete).  ``none`` is used when
            no external identity configuration was found.
        project_code: A masked, stable code derived from the service name.
        source: Where the selection came from (credentials file, environment,
            VCAP services, explicit injection, or none).
        complete: Whether a usable authenticator was produced.  This is local
        metadata and is not included in the report.
        authenticator: The selected authenticator, when complete.  It is
        deliberately excluded from the report and from comparisons/repr.
    """

    authentication_type: str
    project_code: str
    source: str
    complete: bool = True
    authenticator: Any = field(default=None, repr=False, compare=False)

    @property
    def report(self) -> dict:
        """Return the reportable projection of this selection.

        Only the mechanism type, masked project code, and source are exposed.
        Credential and configuration values are never part of the report.
        """
        return {
            'authentication_type': self.authentication_type,
            'project_code': self.project_code,
            'source': self.source,
        }

    def to_dict(self) -> dict:
        """Alias for :attr:`report`, matching the SDK's other ``to_dict`` helpers."""
        return self.report

    def __getitem__(self, key: str) -> Any:
        return self.report[key]

    def __str__(self) -> str:
        return str(self.report)

    def get(self, key: str, default: Any = None) -> Any:
        return self.report.get(key, default)

    def keys(self):
        return self.report.keys()

    def items(self):
        return self.report.items()

    def values(self):
        return self.report.values()

    def __contains__(self, key: object) -> bool:
        return key in self.report

    def __iter__(self):
        return iter(self.report)

    def __len__(self) -> int:
        return len(self.report)


def describe_authenticator(
    authenticator: Any,
    *,
    service_name: Optional[str] = None,
    source: Optional[str] = None,
) -> AuthenticatorSelection:
    """Build the selection metadata for an explicitly supplied authenticator.

    If the authenticator already carries selection metadata (because it was
    obtained from :func:`get_authenticator_from_environment`), that provenance
    wins.  Otherwise the selection is attributed to explicit injection.
    """
    attached = selection_of(authenticator)
    if attached is not None:
        if source is None or source == attached.source:
            if service_name:
                attached = AuthenticatorSelection(
                    attached.authentication_type,
                    mask_project_code(service_name),
                    attached.source,
                    attached.complete,
                    attached.authenticator,
                )
            return attached

    auth_type = _authentication_type_of(authenticator)
    return AuthenticatorSelection(
        authentication_type=auth_type,
        project_code=mask_project_code(service_name),
        source=source or SOURCE_EXPLICIT,
        complete=True,
        authenticator=authenticator,
    )


def attach_selection(authenticator: Any, selection: AuthenticatorSelection) -> None:
    """Store the selection on the authenticator for later provenance checks."""
    try:
        setattr(authenticator, SELECTION_ATTRIBUTE, selection)
        setattr(authenticator, SELECTION_REPORT_ATTRIBUTE, selection.report)
    except (AttributeError, TypeError):  # pragma: no cover - defensive for exotic authenticators
        pass


def selection_of(authenticator: Any) -> Optional[AuthenticatorSelection]:
    """Return selection metadata previously attached to the authenticator."""
    return getattr(authenticator, SELECTION_ATTRIBUTE, None)


def _authentication_type_of(authenticator: Any) -> str:
    method = getattr(authenticator, 'authentication_type', None)
    if callable(method):
        try:
            return str(method())
        except Exception:  # pragma: no cover - defensive only
            pass
    return 'unknown'
