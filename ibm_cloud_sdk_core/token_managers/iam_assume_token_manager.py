# coding: utf-8

# Copyright 2024 IBM All Rights Reserved.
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

from threading import RLock
from typing import Any, Dict, Optional

from ibm_cloud_sdk_core.token_managers.iam_token_manager import IAMTokenManager

from .iam_request_based_token_manager import IAMRequestBasedTokenManager
from ..delegation_approval import DelegationApproval, DelegationApprovalError
from ..private_helpers import _build_user_agent


# pylint: disable=too-many-instance-attributes
class IAMAssumeTokenManager(IAMRequestBasedTokenManager):
    """The IAMAssumeTokenManager takes an api key and information about a trusted profile then performs the necessary
    interactions with the IAM token service to obtain and store a suitable bearer token. This token "assumes" the
    identity of the provided trusted profile.

    Attributes:
        iam_profile_id (str): the ID of the trusted profile
        iam_profile_crn (str): the CRN of the trusted profile
        iam_profile_name (str): the name of the trusted profile (must be used together with `iam_account_id`)
        iam_account_id (str): the ID of the trusted profile (must be used together with `iam_profile_name`)
        iam_delegate (IAMTokenManager): an IAMTokenManager instance used to obtain the user's IAM access token
            from the `apikey`.
        subject_job_id (str): The registered background job this delegation belongs to.
        approval (DelegationApproval): The optional approval covering the delegated target.
        source_generation (int): Monotonic generation of the source credential currently in use.
        url (str): The IAM endpoint to token requests.
        headers (dict): Default headers to be sent with every IAM token request.
        proxies (dict): Proxies to use for communicating with IAM.
        proxies.http (str): The proxy endpoint to use for HTTP requests.
        proxies.https (str): The proxy endpoint to use for HTTPS requests.
        http_config (dict): A dictionary containing values that control the timeout, proxies, and etc of HTTP requests.

    Args:
        apikey: A generated APIKey from IBM Cloud.

    Keyword Args:
        iam_profile_id: the ID of the trusted profile
        iam_profile_crn: the CRN of the trusted profile
        iam_profile_name: the name of the trusted profile (must be used together with `iam_account_id`)
        iam_account_id: the ID of the trusted profile (must be used together with `iam_profile_name`)
        url: The IAM endpoint to token requests. Defaults to None.
        client_id: The client_id and client_secret fields are used to form
            a "basic auth" Authorization header for interactions with the IAM token server.
            Defaults to None.
        client_secret: The client_id and client_secret fields are used to form
            a "basic auth" Authorization header for interactions with the IAM token server.
            Defaults to None.
        disable_ssl_verification: A flag that indicates whether verification of
            the server's SSL certificate should be disabled or not. Defaults to False.
        headers: Default headers to be sent with every IAM token request. Defaults to None.
        proxies: Proxies to use for communicating with IAM. Defaults to None.
        proxies.http: The proxy endpoint to use for HTTP requests.
        proxies.https: The proxy endpoint to use for HTTPS requests.
        scope: The "scope" to use when fetching the bearer token from the IAM token server.
            This can be used to obtain an access token with a specific scope.
        subject_job_id: The registered background job this delegation belongs to.
            Required when ``approval`` is provided.
        approval: An optional :class:`~ibm_cloud_sdk_core.delegation_approval.DelegationApproval`
            that must cover the delegated target and remain valid immediately before the
            exchange request is sent.
    """

    def __init__(
        self,
        apikey: str,
        *,
        iam_profile_id: Optional[str] = None,
        iam_profile_crn: Optional[str] = None,
        iam_profile_name: Optional[str] = None,
        iam_account_id: Optional[str] = None,
        url: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        disable_ssl_verification: bool = False,
        headers: Optional[Dict[str, str]] = None,
        proxies: Optional[Dict[str, str]] = None,
        scope: Optional[str] = None,
        subject_job_id: Optional[str] = None,
        approval: Optional[DelegationApproval] = None,
    ) -> None:
        super().__init__(
            url=url,
            disable_ssl_verification=disable_ssl_verification,
            headers=headers,
            proxies=proxies,
        )

        self.iam_profile_id = iam_profile_id
        self.iam_profile_crn = iam_profile_crn
        self.iam_profile_name = iam_profile_name
        self.iam_account_id = iam_account_id

        if approval is not None:
            if not subject_job_id:
                raise ValueError('`subject_job_id` must be provided when an approval is supplied.')
            if not isinstance(approval, DelegationApproval):
                raise TypeError('approval must be a DelegationApproval')
        self.subject_job_id = subject_job_id
        self.approval = approval
        # Monotonic source credential generation. Incremented whenever a newly obtained
        # source (apikey) token is adopted by the IAM delegate.
        self.source_generation = 0
        self._source_token = None
        self._delegation_lock = RLock()
        # Scope under which the currently cached delegated token was obtained.
        self._delegation_cache_scope = None

        # Create an IAMTokenManager instance that will be used to obtain an IAM access token
        # for the IAM "assume" token exchange. We use the same configuration that's provided
        # for this class, as they have a lot in common.
        self.iam_delegate = IAMTokenManager(
            apikey=apikey,
            url=url,
            client_id=client_id,
            client_secret=client_secret,
            disable_ssl_verification=disable_ssl_verification,
            headers=headers,
            proxies=proxies,
            scope=scope,
        )

        self.request_payload['grant_type'] = 'urn:ibm:params:oauth:grant-type:assume'
        self._set_user_agent(_build_user_agent('iam-assume-authenticator'))

    # Disable all setter methods, inherited from the parent class.
    def __getattribute__(self, name: str) -> Any:
        if name.startswith("set_"):
            raise AttributeError(f"'{self.__class__.__name__}' has no attribute '{name}'")

        return super().__getattribute__(name)

    def _current_target_key(self):
        """Return the canonical delegated target that will be sent to the exchange."""
        if self.iam_profile_id:
            return ('profile_id', self.iam_profile_id)
        if self.iam_profile_crn:
            return ('profile_crn', self.iam_profile_crn)
        return ('profile_name', self.iam_account_id, self.iam_profile_name)

    def _delegation_scope(self):
        """Return the identity of the delegation this manager is currently configured for."""
        approval_id = self.approval.approval_id if self.approval is not None else None
        return (self.subject_job_id, approval_id, self._current_target_key())

    def _invalidate_delegated_cache(self) -> None:
        """Drop a cached delegated token that does not belong to the current scope."""
        self.access_token = None
        self.token_info = {}
        self.expire_time = 0
        self.refresh_time = 0
        self.refresh_token = None
        self._delegation_cache_scope = None

    def get_token(self) -> str:
        """Return a delegated token for the currently configured job and target.

        The cache is scoped to the job, approval, and delegated target. If the manager is
        reconfigured for a different delegation, the previously cached token is discarded
        rather than returned for the new job.
        """
        if self.approval is not None:
            scope = self._delegation_scope()
            if self._delegation_cache_scope is not None and self._delegation_cache_scope != scope:
                self._invalidate_delegated_cache()
        return super().get_token()

    def _adopt_source_token(self, token: str) -> str:
        """Track the generation of the source credential without using it for caching."""
        if token is None:
            token = self.iam_delegate.get_token()
        with self._delegation_lock:
            if token != self._source_token:
                self._source_token = token
                self.source_generation += 1
        return token

    def request_token(self) -> Dict:
        """Retrieves a standard IAM access token by using the IAM token manager
        then obtains another access token for the assumed identity.

        When an approval is configured, the approval is checked while preparing the
        request and again immediately before the exchange is sent.  The latter check
        happens inside a critical section so that the approval cannot expire between
        the check and the exchange request.

        Returns:
            A dictionary that contains the access token of the assumed IAM identity.

        Raises:
            DelegationApprovalError: The approval does not cover the delegated target,
                belongs to another job, or is no longer valid before the exchange.
        """
        # Fetch the user's original IAM access token before trying to assume. This is
        # deliberately done outside the delegation lock: a concurrent source refresh
        # must not serialize (or extend) a delegation approval.
        source_token = self._adopt_source_token(self.iam_delegate.get_token())
        # The exchange payload carries the source credential and the approved target.
        # This mirrors the behavior of the original implementation, which kept the
        # fetched source token in the request payload for inspection/caching purposes.
        self.request_payload['access_token'] = source_token

        if self.iam_profile_crn:
            self.request_payload['profile_crn'] = self.iam_profile_crn
        if self.iam_profile_id:
            self.request_payload['profile_id'] = self.iam_profile_id
        else:
            self.request_payload['profile_name'] = self.iam_profile_name
            self.request_payload['account'] = self.iam_account_id

        if self.approval is not None:
            self._verify_approval(now=self._get_current_time())

        # Make sure that the unsupported attributes will never be included in the requests.
        self.client_id = None
        self.client_secret = None
        self.scope = None

        if self.approval is None:
            return super().request_token()

        # Re-check the approval immediately before the exchange request is sent. The lock
        # is held across the check and the request so that the approval cannot expire
        # between them.
        with self._delegation_lock:
            self._verify_approval(now=self._get_current_time())
            token_response = super().request_token()
            self.approval.consume(source_generation=self.source_generation)
            return token_response

    def _verify_approval(self, *, now: int) -> None:
        """Reject the delegation unless the approval covers this job/target and is current."""
        target_key = self._current_target_key()
        reason = self.approval.validity_reason(self.subject_job_id, target_key, now=now)
        if reason is None:
            return
        raise DelegationApprovalError(
            message='Delegation target is not covered by a valid approval ({0}).'.format(reason),
            approval_id=self.approval.approval_id,
            subject_job_id=self.subject_job_id,
            target_profile_id=target_key[1],
            reason=reason,
        )

    def _save_token_info(self, token_response: Dict) -> None:
        super()._save_token_info(token_response)
        # Set refresh token to None unconditionally.
        self.refresh_token = None
        if self.approval is not None:
            # A delegated token is never usable past the approval that produced it, even
            # if the IAM-issued JWT has a longer TTL.
            approval_expiry = self.approval.expires_at
            if self.expire_time is None or self.expire_time > approval_expiry:
                self.expire_time = approval_expiry
            if self.refresh_time is None or self.refresh_time > approval_expiry:
                self.refresh_time = approval_expiry
            self._delegation_cache_scope = self._delegation_scope()

    def delegation_target(self):
        """Return the canonical delegated target (profile id, CRN, or name/account)."""
        return self._current_target_key()
