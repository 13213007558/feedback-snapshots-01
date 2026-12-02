# coding: utf-8

# Copyright 2019, 2025 IBM All Rights Reserved.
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

import json
from .authenticators import (
    Authenticator,
    BasicAuthenticator,
    BearerTokenAuthenticator,
    ContainerAuthenticator,
    CloudPakForDataAuthenticator,
    IAMAuthenticator,
    IAMAssumeAuthenticator,
    NoAuthAuthenticator,
    VPCInstanceAuthenticator,
    MCSPAuthenticator,
    MCSPV2Authenticator,
)
from .utils import read_external_sources_with_source, string_to_bool
from .logger import get_logger
from .authenticator_selection import (
    AuthenticatorSelection,
    SOURCE_EXPLICIT,
    SOURCE_NONE,
    attach_selection,
    mask_project_code,
)

logger = get_logger()


def get_authenticator_from_environment(service_name: str) -> Authenticator:
    """Look for external configuration of authenticator.

    Try to get authenticator from external sources, with the following priority:
    1. Credentials file(ibm-credentials.env)
    2. Environment variables
    3. VCAP Services(Cloud Foundry)

    Args:
        service_name: The service name.

    Returns:
        The authenticator found from service information.
    """
    logger.debug('Get authenticator from environment, key=%s', service_name)
    authenticator = None
    config, source = read_external_sources_with_source(service_name)
    if config:
        authenticator = __construct_authenticator(config)
    if authenticator is not None:
        selection = AuthenticatorSelection(
            authentication_type=authenticator.authentication_type(),
            project_code=mask_project_code(service_name),
            source=source,
            complete=True,
            authenticator=authenticator,
        )
        attach_selection(authenticator, selection)
        logger.debug('Returning authenticator, type=%s', authenticator.authentication_type())
    return authenticator


def get_authenticator_selection(service_name: str) -> AuthenticatorSelection:
    """Resolve the identity selection for a service.

    The returned object exposes a ``report`` containing only the mechanism type,
    masked project code, and source.  It also carries the selected authenticator
    so a client can pin it; the authenticator is intentionally excluded from the
    report, ``repr`` and equality.

    Unlike :func:`get_authenticator_from_environment`, this entry point always
    returns a selection, including when the external configuration is incomplete
    (for example an ``AUTH_TYPE`` without the credentials it requires) or when a
    full authenticator cannot be constructed.  In those cases the selection has
    ``complete=False`` and still reports the attempted mechanism and the source
    that supplied the configuration, so a wrong or half configuration can be
    checked without inspecting the configuration values.

    Args:
        service_name: The service name.

    Returns:
        An AuthenticatorSelection describing the selected mechanism, masked
        project code, and configuration source.
    """
    config, source = read_external_sources_with_source(service_name)
    if not config:
        return AuthenticatorSelection(
            authentication_type='none',
            project_code=mask_project_code(service_name),
            source=SOURCE_NONE,
            complete=False,
        )

    auth_type = _determine_auth_type(config)
    authenticator = None
    # A half configuration (or invalid values) is reported by its attempted
    # mechanism and source; no configuration values are echoed.
    if _has_required_properties(config, auth_type):
        authenticator = __construct_authenticator(config)

    selection = AuthenticatorSelection(
        authentication_type=auth_type if authenticator is None else authenticator.authentication_type(),
        project_code=mask_project_code(service_name),
        source=source,
        complete=authenticator is not None,
        authenticator=authenticator,
    )
    if authenticator is not None:
        attach_selection(authenticator, selection)
    logger.debug(
        'Resolved authenticator selection, project=%s, type=%s, source=%s, complete=%s',
        selection.project_code,
        selection.authentication_type,
        selection.source,
        selection.complete,
    )
    return selection


_AUTH_TYPE_CANONICAL = {
    Authenticator.AUTHTYPE_BASIC.lower(): Authenticator.AUTHTYPE_BASIC,
    Authenticator.AUTHTYPE_BEARERTOKEN.lower(): Authenticator.AUTHTYPE_BEARERTOKEN,
    Authenticator.AUTHTYPE_IAM.lower(): Authenticator.AUTHTYPE_IAM,
    Authenticator.AUTHTYPE_IAM_ASSUME.lower(): Authenticator.AUTHTYPE_IAM_ASSUME,
    Authenticator.AUTHTYPE_CONTAINER.lower(): Authenticator.AUTHTYPE_CONTAINER,
    Authenticator.AUTHTYPE_CP4D.lower(): Authenticator.AUTHTYPE_CP4D,
    Authenticator.AUTHTYPE_VPC.lower(): Authenticator.AUTHTYPE_VPC,
    Authenticator.AUTHTYPE_NOAUTH.lower(): Authenticator.AUTHTYPE_NOAUTH,
    Authenticator.AUTHTYPE_MCSP.lower(): Authenticator.AUTHTYPE_MCSP,
    Authenticator.AUTHTYPE_MCSPV2.lower(): Authenticator.AUTHTYPE_MCSPV2,
}


def _has_required_properties(config: dict, auth_type: str) -> bool:
    """Return whether the configured mechanism has its mandatory properties.

    This is a structural check only: it never copies or reports any value. It
    lets a half configuration be reported as ``complete=False`` instead of
    surfacing a raw constructor error (or silently constructing an unusable
    authenticator) when a selection receipt is requested.
    """
    if auth_type == Authenticator.AUTHTYPE_BASIC.lower():
        return bool(config.get('USERNAME') and config.get('PASSWORD'))
    if auth_type == Authenticator.AUTHTYPE_BEARERTOKEN.lower():
        return bool(config.get('BEARER_TOKEN'))
    if auth_type == Authenticator.AUTHTYPE_CONTAINER.lower():
        return bool(config.get('IAM_PROFILE_NAME') or config.get('IAM_PROFILE_ID'))
    if auth_type == Authenticator.AUTHTYPE_CP4D.lower():
        return bool(config.get('USERNAME') and config.get('URL') and (config.get('PASSWORD') or config.get('APIKEY')))
    if auth_type == Authenticator.AUTHTYPE_IAM.lower():
        return bool(config.get('APIKEY'))
    if auth_type == Authenticator.AUTHTYPE_IAM_ASSUME.lower():
        profile_count = sum(
            bool(config.get(key)) for key in ('IAM_PROFILE_ID', 'IAM_PROFILE_CRN', 'IAM_PROFILE_NAME')
        )
        if profile_count != 1:
            return False
        if config.get('IAM_PROFILE_NAME') and not config.get('IAM_ACCOUNT_ID'):
            return False
        return bool(config.get('APIKEY'))
    if auth_type == Authenticator.AUTHTYPE_MCSP.lower():
        return bool(config.get('APIKEY') and config.get('AUTH_URL'))
    if auth_type == Authenticator.AUTHTYPE_MCSPV2.lower():
        return bool(
            config.get('APIKEY')
            and config.get('AUTH_URL')
            and config.get('SCOPE_COLLECTION_TYPE')
            and config.get('SCOPE_ID')
        )
    if auth_type == Authenticator.AUTHTYPE_NOAUTH.lower():
        return True
    # VPC defaults its metadata endpoint, so only a conflicting profile choice
    # is structurally invalid.
    if auth_type == Authenticator.AUTHTYPE_VPC.lower():
        profile_count = sum(
            bool(config.get(key)) for key in ('IAM_PROFILE_ID', 'IAM_PROFILE_CRN', 'IAM_PROFILE_NAME')
        )
        return profile_count <= 1
    return False


def _determine_auth_type(config: dict) -> str:
    """Return the canonical mechanism implied by external configuration."""
    if config.get('AUTH_TYPE'):
        raw = config.get('AUTH_TYPE')
    elif config.get('AUTHTYPE'):
        raw = config.get('AUTHTYPE')
    elif config.get('APIKEY'):
        raw = Authenticator.AUTHTYPE_IAM
    else:
        raw = Authenticator.AUTHTYPE_CONTAINER
    normalized = str(raw).lower()
    return _AUTH_TYPE_CANONICAL.get(normalized, normalized)


def describe_explicit_authenticator(authenticator: Authenticator, service_name: str = None) -> AuthenticatorSelection:
    """Describe an explicitly injected authenticator for reporting purposes."""
    return AuthenticatorSelection(
        authentication_type=authenticator.authentication_type(),
        project_code=mask_project_code(service_name),
        source=SOURCE_EXPLICIT,
        complete=True,
        authenticator=authenticator,
    )


# pylint: disable=too-many-branches
# pylint: disable=too-many-statements
def __construct_authenticator(config: dict) -> Authenticator:
    # Determine the authentication type if not specified explicitly.
    if config.get('AUTH_TYPE'):
        auth_type = config.get('AUTH_TYPE')
    elif config.get('AUTHTYPE'):
        auth_type = config.get('AUTHTYPE')
    else:
        # If authtype wasn't specified explicitly, then determine the default.
        # If the APIKEY property is specified, then it should be IAM, otherwise Container Auth.
        if config.get('APIKEY'):
            auth_type = Authenticator.AUTHTYPE_IAM
        else:
            auth_type = Authenticator.AUTHTYPE_CONTAINER

    auth_type = auth_type.lower()
    authenticator = None

    if auth_type == Authenticator.AUTHTYPE_BASIC.lower():
        authenticator = BasicAuthenticator(username=config.get('USERNAME'), password=config.get('PASSWORD'))
    elif auth_type == Authenticator.AUTHTYPE_BEARERTOKEN.lower():
        authenticator = BearerTokenAuthenticator(bearer_token=config.get('BEARER_TOKEN'))
    elif auth_type == Authenticator.AUTHTYPE_CONTAINER.lower():
        authenticator = ContainerAuthenticator(
            cr_token_filename=config.get('CR_TOKEN_FILENAME'),
            iam_profile_name=config.get('IAM_PROFILE_NAME'),
            iam_profile_id=config.get('IAM_PROFILE_ID'),
            url=config.get('AUTH_URL'),
            client_id=config.get('CLIENT_ID'),
            client_secret=config.get('CLIENT_SECRET'),
            disable_ssl_verification=string_to_bool(config.get('AUTH_DISABLE_SSL', 'false')),
            scope=config.get('SCOPE'),
        )
    elif auth_type == Authenticator.AUTHTYPE_CP4D.lower():
        authenticator = CloudPakForDataAuthenticator(
            username=config.get('USERNAME'),
            password=config.get('PASSWORD'),
            url=config.get('AUTH_URL'),
            apikey=config.get('APIKEY'),
            account_id=config.get('CP4D_ACCOUNT_ID'),
            disable_ssl_verification=string_to_bool(config.get('AUTH_DISABLE_SSL', 'false')),
        )
    elif auth_type == Authenticator.AUTHTYPE_IAM.lower() and config.get('APIKEY'):
        authenticator = IAMAuthenticator(
            apikey=config.get('APIKEY'),
            url=config.get('AUTH_URL'),
            client_id=config.get('CLIENT_ID'),
            client_secret=config.get('CLIENT_SECRET'),
            disable_ssl_verification=string_to_bool(config.get('AUTH_DISABLE_SSL', 'false')),
            scope=config.get('SCOPE'),
        )
    elif auth_type == Authenticator.AUTHTYPE_IAM_ASSUME.lower():
        authenticator = IAMAssumeAuthenticator(
            apikey=config.get('APIKEY'),
            iam_profile_id=config.get('IAM_PROFILE_ID'),
            iam_profile_crn=config.get('IAM_PROFILE_CRN'),
            iam_profile_name=config.get('IAM_PROFILE_NAME'),
            iam_account_id=config.get('IAM_ACCOUNT_ID'),
            url=config.get('AUTH_URL'),
            client_id=config.get('CLIENT_ID'),
            client_secret=config.get('CLIENT_SECRET'),
            disable_ssl_verification=string_to_bool(config.get('AUTH_DISABLE_SSL', 'false')),
            scope=config.get('SCOPE'),
        )
    elif auth_type == Authenticator.AUTHTYPE_VPC.lower():
        authenticator = VPCInstanceAuthenticator(
            iam_profile_crn=config.get('IAM_PROFILE_CRN'),
            iam_profile_id=config.get('IAM_PROFILE_ID'),
            iam_profile_name=config.get('IAM_PROFILE_NAME'),
            url=config.get('AUTH_URL'),
            service_version=config.get('VPC_IMS_VERSION'),
        )
    elif auth_type == Authenticator.AUTHTYPE_MCSP.lower():
        authenticator = MCSPAuthenticator(
            apikey=config.get('APIKEY'),
            url=config.get('AUTH_URL'),
        )
    elif auth_type == Authenticator.AUTHTYPE_MCSPV2.lower():
        # Required arguments.
        apikey = config.get('APIKEY')
        url = config.get('AUTH_URL')
        scope_collection_type = config.get('SCOPE_COLLECTION_TYPE')
        scope_id = config.get('SCOPE_ID')

        # Optional arguments.
        optional_args = {}
        str_value = config.get("INCLUDE_BUILTIN_ACTIONS")
        if str_value is not None:
            optional_args['include_builtin_actions'] = string_to_bool(str_value)

        str_value = config.get("INCLUDE_CUSTOM_ACTIONS")
        if str_value is not None:
            optional_args['include_custom_actions'] = string_to_bool(str_value)

        str_value = config.get("INCLUDE_ROLES")
        if str_value is not None:
            optional_args['include_roles'] = string_to_bool(str_value)

        str_value = config.get("PREFIX_ROLES")
        if str_value is not None:
            optional_args['prefix_roles'] = string_to_bool(str_value)

        str_value = config.get("CALLER_EXT_CLAIM")
        if str_value is not None:
            try:
                optional_args['caller_ext_claim'] = json.loads(str_value)
            except Exception as caused_by:
                msg = 'An error occurred while unmarshalling the CALLER_EXT_CLAIM configuration property: {0}'.format(
                    str_value
                )
                raise ValueError(msg) from caused_by

        str_value = config.get("AUTH_DISABLE_SSL")
        if str_value is not None:
            optional_args['disable_ssl_verification'] = string_to_bool(str_value)

        authenticator = MCSPV2Authenticator(
            apikey=apikey, url=url, scope_collection_type=scope_collection_type, scope_id=scope_id, **optional_args
        )
    elif auth_type == Authenticator.AUTHTYPE_NOAUTH.lower():
        authenticator = NoAuthAuthenticator()

    return authenticator
