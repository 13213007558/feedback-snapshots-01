"""Read-only diagnosis of WebAuthn signature counter timelines.

The helpers in this module do not change authentication behavior. They replay
already-received authentication responses through
``verify_authentication_response()`` against an in-memory stand-in for an RP's
credential store, then report only what the library's own checks can prove.

A zero counter is deliberately not treated as evidence of a replayed response.
Some authenticators never increment their signature counter; two observations
of ``0`` from such a device are consistent with two genuine ceremonies.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence, Union

from ..authentication.verify_authentication_response import (
    VerifiedAuthentication,
    verify_authentication_response,
)
from ..helpers import base64url_to_bytes, parse_authenticator_data
from ..helpers.exceptions import InvalidAuthenticationResponse, WebAuthnException


class EventVerdict(str, Enum):
    """What the library's checks established for a single observed event."""

    ACCEPTED = "accepted"
    """The response verified and the count check passed."""

    REJECTED_NON_INCREASING = "rejected_non_increasing"
    """The response verified but its count was not greater than the stored count."""

    REJECTED_OTHER = "rejected_other"
    """The response failed a check unrelated to the counter."""


class CounterObservation(str, Enum):
    """How an observed event relates to the preceding stored state."""

    INITIAL = "initial"
    """No prior count was stored; nothing about incrementing is proven."""

    INCREMENTED = "incremented"
    """A positive count increased over a positive stored count."""

    ZERO_COUNT_UNPROVEN = "zero_count_unproven"
    """The observed count is zero, so replay cannot be distinguished from a
    device that never increments."""

    NON_INCREASING = "non_increasing"
    """A positive count did not increase over the stored count."""

    UNVERIFIED = "unverified"
    """The response failed a check unrelated to the counter."""


@dataclass(frozen=True)
class StoredSignCount:
    """A count as held by an RP."""

    value: int
    source: str
    """Human-readable provenance, e.g. ``"registration"`` or ``"authentication"``."""


@dataclass
class CounterEvent:
    """One authentication response replayed through the library."""

    sequence: int
    """Arrival order within the supplied timeline."""

    stored_before: Optional[StoredSignCount]
    reported_count: Optional[int]
    verdict: EventVerdict
    observation: CounterObservation
    stored_after: StoredSignCount
    reason: Optional[str] = None
    verified: Optional[VerifiedAuthentication] = None


@dataclass
class CounterEvidence:
    """A fact the library can prove, or a question it cannot answer."""

    fact: str
    event_sequences: List[int] = field(default_factory=list)


@dataclass
class CounterTimeline:
    """The outcome of replaying a sequence of authentication responses."""

    events: List[CounterEvent]
    evidence: List[CounterEvidence]
    gaps: List[str]
    non_incrementing_suspected: bool

    @property
    def replay_inferred(self) -> bool:
        """Whether any event was rejected specifically for a non-increasing count."""

        return any(e.verdict == EventVerdict.REJECTED_NON_INCREASING for e in self.events)


class InMemorySignCountStore:
    """Minimal in-memory stand-in for an RP's credential counter table."""

    def __init__(self, initial: Optional[Dict[bytes, int]] = None) -> None:
        self._counts: Dict[bytes, StoredSignCount] = {}
        if initial:
            for credential_id, count in initial.items():
                self._counts[credential_id] = StoredSignCount(value=count, source="seed")

    def get(self, credential_id: bytes) -> Optional[StoredSignCount]:
        return self._counts.get(credential_id)

    def put(self, credential_id: bytes, count: int, source: str) -> StoredSignCount:
        stored = StoredSignCount(value=count, source=source)
        self._counts[credential_id] = stored
        return stored


def interpret_stored_count(stored: Optional[StoredSignCount]) -> str:
    """Classify what a stored count alone can and cannot support.

    A stored ``0`` only means the last count this credential reported was
    zero. It does not establish that the device ever increments, and it does
    not establish that any subsequent zero is a replay.
    """

    if stored is None:
        return "no prior count was recorded, so only the initial event can be judged"
    if stored.value == 0:
        return (
            "the stored count is zero, so non-incrementing cannot be ruled out; "
            "a later zero is not proof of replay"
        )
    return (
        "the stored count is positive, so a later count that does not increase is "
        "a non-increasing count as observed by this RP"
    )


def _observation_for(
    stored_before: Optional[StoredSignCount], reported: int
) -> CounterObservation:
    if stored_before is None:
        return CounterObservation.INITIAL
    if reported == 0:
        return CounterObservation.ZERO_COUNT_UNPROVEN
    if reported > stored_before.value:
        return CounterObservation.INCREMENTED
    return CounterObservation.NON_INCREASING


def diagnose_counter_timeline(
    *,
    events: Sequence[Dict[str, Any]],
    credential_public_key: bytes,
    expected_rp_id: str,
    expected_origin: Union[str, List[str]],
    expected_challenge_for_event: Sequence[Union[bytes, str]],
    store: Optional[InMemorySignCountStore] = None,
    require_user_verification: bool = False,
) -> CounterTimeline:
    """Replay authentication responses in arrival order and report the evidence.

    ``events`` are authentication credential JSON dicts (or parsed
    ``AuthenticationCredential`` instances) in the order the RP actually
    received them. Each event carries the challenge the RP issued for that
    ceremony; ``expected_challenge_for_event`` must be the same length and in
    the same order.

    Rejections are recorded as evidence rather than raised, so a torn or
    reversed timeline can be walked end to end.
    """

    if len(events) != len(expected_challenge_for_event):
        raise ValueError(
            "expected_challenge_for_event must have one challenge per event"
        )

    active_store = store if store is not None else InMemorySignCountStore()
    timeline_events: List[CounterEvent] = []
    evidence: List[CounterEvidence] = []
    gaps: List[str] = []

    for sequence, (credential, challenge) in enumerate(
        zip(events, expected_challenge_for_event)
    ):
        if isinstance(challenge, str):
            challenge = base64url_to_bytes(challenge)

        raw_id = _raw_id(credential)
        try:
            reported_before_check = _reported_count(_authenticator_data(credential))
        except WebAuthnException:
            reported_before_check = None
        stored_before = active_store.get(raw_id)

        try:
            verified = verify_authentication_response(
                credential=credential,
                expected_challenge=challenge,
                expected_rp_id=expected_rp_id,
                expected_origin=expected_origin,
                credential_public_key=credential_public_key,
                credential_current_sign_count=(
                    stored_before.value if stored_before is not None else 0
                ),
                require_user_verification=require_user_verification,
            )
        except (InvalidAuthenticationResponse, WebAuthnException) as exc:
            reason = str(exc)
            if "was not greater than current count" in reason:
                reported = reported_before_check
                observation = (
                    CounterObservation.ZERO_COUNT_UNPROVEN
                    if reported == 0
                    else CounterObservation.NON_INCREASING
                )
                timeline_events.append(
                    CounterEvent(
                        sequence=sequence,
                        stored_before=stored_before,
                        reported_count=reported,
                        verdict=EventVerdict.REJECTED_NON_INCREASING,
                        observation=observation,
                        stored_after=stored_before
                        or StoredSignCount(value=0, source="unchanged"),
                        reason=reason,
                    )
                )
            else:
                timeline_events.append(
                    CounterEvent(
                        sequence=sequence,
                        stored_before=stored_before,
                        reported_count=reported_before_check,
                        verdict=EventVerdict.REJECTED_OTHER,
                        observation=CounterObservation.UNVERIFIED,
                        stored_after=stored_before
                        or StoredSignCount(value=0, source="unchanged"),
                        reason=reason,
                    )
                )
            continue

        observation = _observation_for(stored_before, verified.new_sign_count)
        stored_after = active_store.put(
            raw_id,
            verified.new_sign_count,
            source=f"authentication event {sequence}",
        )
        timeline_events.append(
            CounterEvent(
                sequence=sequence,
                stored_before=stored_before,
                reported_count=verified.new_sign_count,
                verdict=EventVerdict.ACCEPTED,
                observation=observation,
                stored_after=stored_after,
                verified=verified,
            )
        )

    _collect_evidence(timeline_events, evidence, gaps)

    zero_events = [e for e in timeline_events if e.reported_count == 0]
    non_incrementing_suspected = bool(zero_events) and not any(
        e.observation == CounterObservation.INCREMENTED for e in timeline_events
    )

    return CounterTimeline(
        events=timeline_events,
        evidence=evidence,
        gaps=list(dict.fromkeys(gaps)),
        non_incrementing_suspected=non_incrementing_suspected,
    )


def diagnosis_is_actionable(timeline: CounterTimeline) -> bool:
    """Whether the timeline justifies acting on a replay/counter concern.

    A non-increasing zero count alone is not actionable because it is
    indistinguishable from an authenticator that never increments.
    """

    return any(
        e.observation == CounterObservation.NON_INCREASING for e in timeline.events
    )


def _collect_evidence(
    events: List[CounterEvent],
    evidence: List[CounterEvidence],
    gaps: List[str],
) -> None:
    for event in events:
        seqs = [event.sequence]
        if event.verdict == EventVerdict.ACCEPTED:
            evidence.append(
                CounterEvidence(
                    fact=(
                        f"event {event.sequence} verified: response count "
                        f"{event.reported_count} against stored "
                        f"{event.stored_before.value if event.stored_before else 'none'}"
                    ),
                    event_sequences=seqs,
                )
            )
        elif event.verdict == EventVerdict.REJECTED_NON_INCREASING:
            if event.observation == CounterObservation.ZERO_COUNT_UNPROVEN:
                evidence.append(
                    CounterEvidence(
                        fact=(
                            f"event {event.sequence} reported count 0 against a stored "
                            f"count of {event.stored_before.value if event.stored_before else 0}; "
                            "a zero count cannot distinguish replay from a device that "
                            "never increments"
                        ),
                        event_sequences=seqs,
                    )
                )
            else:
                evidence.append(
                    CounterEvidence(
                        fact=(
                            f"event {event.sequence} reported count {event.reported_count}, "
                            f"not greater than stored count "
                            f"{event.stored_before.value if event.stored_before else 0}; "
                            "consistent with a replayed or reordered response"
                        ),
                        event_sequences=seqs,
                    )
                )
        elif event.verdict == EventVerdict.REJECTED_OTHER:
            evidence.append(
                CounterEvidence(
                    fact=(
                        f"event {event.sequence} failed a non-counter check: {event.reason}"
                    ),
                    event_sequences=seqs,
                )
            )

    # Evidence that one event was accepted and a later one repeated its count.
    accepted = [e for e in events if e.verdict == EventVerdict.ACCEPTED]
    rejected = [e for e in events if e.verdict == EventVerdict.REJECTED_NON_INCREASING]
    for later in rejected:
        for earlier in accepted:
            if earlier.sequence >= later.sequence:
                continue
            if (
                earlier.reported_count == later.reported_count
                and later.observation == CounterObservation.NON_INCREASING
            ):
                evidence.append(
                    CounterEvidence(
                        fact=(
                            f"events {earlier.sequence} and {later.sequence} carry the same "
                            f"positive count {later.reported_count}; arrival order, not the "
                            "counter alone, decides which is the newer ceremony"
                        ),
                        event_sequences=[earlier.sequence, later.sequence],
                    )
                )
                break

    if any(e.observation == CounterObservation.INITIAL for e in events):
        gaps.append(
            "no stored count existed before the first event, so the first event "
            "cannot be used to prove that the device increments"
        )

    if any(
        e.observation == CounterObservation.ZERO_COUNT_UNPROVEN for e in events
    ):
        gaps.append(
            "every observed count for the zero-count case is zero; the supplied "
            "events contain no signed assertion from that credential with a "
            "positive count, so incrementing cannot be proven or disproven"
        )

    if not any(e.observation == CounterObservation.INCREMENTED for e in events):
        gaps.append(
            "no positive count was observed to increase, so the authenticator's "
            "incrementing behavior is unestablished"
        )

    for event in events:
        if event.verdict == EventVerdict.REJECTED_NON_INCREASING:
            gaps.append(
                f"event {event.sequence} was rejected by this RP's stored count; the "
                "supplied events carry no independent ordering metadata (ceremony "
                "timestamps, challenge issuance records, or client logs)"
            )


def _raw_id(credential: Any) -> bytes:
    if isinstance(credential, dict):
        value = credential.get("rawId")
        if not isinstance(value, str):
            raise ValueError("credential is missing rawId")
        return base64url_to_bytes(value)
    return credential.raw_id


def _authenticator_data(credential: Any) -> bytes:
    if isinstance(credential, dict):
        value = credential.get("response", {}).get("authenticatorData")
        if not isinstance(value, str):
            raise ValueError("credential is missing response.authenticatorData")
        return base64url_to_bytes(value)
    return credential.response.authenticator_data


def _reported_count(authenticator_data: bytes) -> Optional[int]:
    return parse_authenticator_data(authenticator_data).sign_count
