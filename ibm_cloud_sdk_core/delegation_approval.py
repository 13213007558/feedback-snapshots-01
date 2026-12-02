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

"""Optional target pre-approval for IAM "assume" delegations.

An approval binds the delegated identity (the trusted profile that is the target of
the ``urn:ibm:params:oauth:grant-type:assume`` exchange) and its validity window to a
registered background job.  It is intentionally independent of the source credential
(the apikey): refreshing the source token, or another job reusing the same apikey, must
not extend or redirect the approval.

The token manager evaluates the approval twice: while preparing the exchange and
immediately before the exchange request is sent.  If the approval has expired in
between, no exchange request is sent.
"""

import time
from typing import Any, Callable, Dict, Optional, Tuple

from .api_exception import ApiException

APPROVAL_EXPIRED = 'approval_expired'
APPROVAL_TARGET_MISMATCH = 'approval_target_mismatch'
APPROVAL_JOB_MISMATCH = 'approval_job_mismatch'


class DelegationApprovalError(ApiException):
    """Raised when a delegation exchange is not covered by a currently valid approval.

    Args:
        code: HTTP-like status code (403 by default) describing the rejected delegation.
        message: The safe, secret-free reason for the rejection.
        approval_id: The approval that was evaluated, if any.
        subject_job_id: The registered job the exchange was prepared for.
        target_profile_id: The trusted profile that would have been the exchange target.
        reason: One of :data:`APPROVAL_EXPIRED`, :data:`APPROVAL_TARGET_MISMATCH`,
            or :data:`APPROVAL_JOB_MISMATCH`.

    Attributes:
        approval_id (str): The evaluated approval id.
        subject_job_id (str): The job the rejected exchange belonged to.
        target_profile_id (str): The trusted profile the rejected exchange targeted.
        reason (str): Stable machine-readable rejection reason.
    """

    def __init__(
        self,
        code: int = 403,
        *,
        message: str,
        approval_id: Optional[str] = None,
        subject_job_id: Optional[str] = None,
        target_profile_id: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> None:
        super().__init__(code, message=message)
        self.approval_id = approval_id
        self.subject_job_id = subject_job_id
        self.target_profile_id = target_profile_id
        self.reason = reason


class DelegationApproval:
    """A pre-approval covering one delegated target for one registered job.

    The approval is a pure data object.  It never holds a credential and the SDK never
    mutates it, except for recording consumption of a ``single_use`` approval.

    Exactly one of ``target_profile_id``, ``target_profile_crn`` or
    ``target_profile_name`` must be provided.  ``target_account_id`` may only be used
    together with ``target_profile_name``.  The approval is compared against the actual
    target parameters that will be sent to the IAM exchange service.

    Args:
        subject_job_id: The registered background job this delegation belongs to.
        expires_at: Epoch seconds after which the approval is no longer valid. Required.
        target_profile_id: The trusted profile id that may be assumed.
        target_profile_crn: The trusted profile CRN that may be assumed.
        target_profile_name: The trusted profile name that may be assumed.
        target_account_id: The account containing ``target_profile_name``.
        approval_id: Optional stable identifier for the approval.
        approved_at: Epoch seconds when the approval was granted. Defaults to now.
        single_use: Whether the approval may cover at most one exchange. Defaults to False.
        clock: Optional zero-argument callable returning epoch seconds.

    Raises:
        ValueError: When required fields are missing, the target is ambiguous, or the
            expiry precedes the approval time.
    """

    # pylint: disable=too-many-instance-attributes
    def __init__(
        self,
        *,
        subject_job_id: str,
        expires_at: int,
        target_profile_id: Optional[str] = None,
        target_profile_crn: Optional[str] = None,
        target_profile_name: Optional[str] = None,
        target_account_id: Optional[str] = None,
        approval_id: Optional[str] = None,
        approved_at: Optional[int] = None,
        single_use: bool = False,
        clock: Optional[Callable[[], int]] = None,
    ) -> None:
        if not subject_job_id or not isinstance(subject_job_id, str):
            raise ValueError('`subject_job_id` is required and must be a string.')
        selectors = [target_profile_id, target_profile_crn, target_profile_name]
        if list(map(bool, selectors)).count(True) != 1:
            raise ValueError(
                'Exactly one of `target_profile_id`, `target_profile_crn`, or `target_profile_name` '
                'must be specified.'
            )
        if target_profile_name and not target_account_id:
            raise ValueError('`target_profile_name` and `target_account_id` must be provided together.')
        if target_account_id and not target_profile_name:
            raise ValueError('`target_account_id` may only be used with `target_profile_name`.')
        if isinstance(expires_at, bool) or not isinstance(expires_at, int):
            raise ValueError('`expires_at` must be an integer epoch timestamp.')
        if not isinstance(single_use, bool):
            raise ValueError('`single_use` must be a bool.')

        self._clock = clock or (lambda: int(time.time()))
        approved_at_value = self._clock() if approved_at is None else approved_at
        if isinstance(approved_at_value, bool) or not isinstance(approved_at_value, int):
            raise ValueError('`approved_at` must be an integer epoch timestamp.')
        if expires_at <= approved_at_value:
            raise ValueError('`expires_at` must be later than `approved_at`.')

        self.subject_job_id = subject_job_id
        self.target_key = self._build_target_key(
            target_profile_id, target_profile_crn, target_profile_name, target_account_id
        )
        self.approval_id = approval_id or 'approval-{0}-{1}'.format(subject_job_id, self.target_key[1])
        self.approved_at = approved_at_value
        self.expires_at = expires_at
        self.single_use = single_use
        self.consumed_at: Optional[int] = None
        self.consumed_by_source_generation: Optional[int] = None

    @staticmethod
    def _build_target_key(
        target_profile_id: Optional[str],
        target_profile_crn: Optional[str],
        target_profile_name: Optional[str],
        target_account_id: Optional[str],
    ) -> Tuple:
        if target_profile_id:
            return ('profile_id', target_profile_id)
        if target_profile_crn:
            return ('profile_crn', target_profile_crn)
        return ('profile_name', target_account_id, target_profile_name)

    @property
    def target_profile_id(self) -> Optional[str]:
        """The approved profile id, if the approval targets a profile id."""
        return self.target_key[1] if self.target_key[0] == 'profile_id' else None

    def is_valid_for(self, subject_job_id: str, target_key: Tuple, *, now: Optional[int] = None) -> bool:
        """Return True when this approval covers the given job and target at ``now``."""
        return self.validity_reason(subject_job_id, target_key, now=now) is None

    def coverage_reason(self, subject_job_id: str, target_key: Tuple) -> Optional[str]:
        """Return a rejection reason for job/target coverage only, ignoring expiry."""
        if subject_job_id != self.subject_job_id:
            return APPROVAL_JOB_MISMATCH
        if tuple(target_key) != self.target_key:
            return APPROVAL_TARGET_MISMATCH
        return None

    def validity_reason(self, subject_job_id: str, target_key: Tuple, *, now: Optional[int] = None) -> Optional[str]:
        """Return a stable rejection reason, or None when the approval is valid at ``now``."""
        current_time = self._clock() if now is None else now
        if current_time >= self.expires_at:
            return APPROVAL_EXPIRED
        if self.single_use and self.consumed_at is not None:
            return APPROVAL_EXPIRED
        return self.coverage_reason(subject_job_id, target_key)

    def consume(self, *, source_generation: Optional[int] = None) -> None:
        """Record that this approval covered an exchange (used for single-use approvals)."""
        if self.consumed_at is None:
            self.consumed_at = self._clock()
            self.consumed_by_source_generation = source_generation

    def to_dict(self) -> Dict[str, Any]:
        """Return a secret-free JSON-serializable representation."""
        return {
            'approval_id': self.approval_id,
            'subject_job_id': self.subject_job_id,
            'target_key': list(self.target_key),
            'approved_at': self.approved_at,
            'expires_at': self.expires_at,
            'single_use': self.single_use,
            'consumed_at': self.consumed_at,
            'consumed_by_source_generation': self.consumed_by_source_generation,
        }
