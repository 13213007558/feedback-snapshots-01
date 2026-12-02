# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""Acceptance tests for the optional DNSSEC rotation trust view.

This module exercises the rotation trust feature added to the RRset
(``dns.dnssec.validate`` / ``dns.dnssec.scan_rrsigs``) and single-signature
(``dns.dnssec.validate_rrsig`` / ``dns.dnssec.evaluate_rrsig``) paths.

The scenario mirrors the internal key-rotation review request
(FB-20261203-WORK-57094):

* two local zones (``alpha.test.`` and ``beta.test.``), each with its own
  test keys and three generations of ordinary ED25519 signatures produced
  before and after a key rotation;
* one identical signature set is read by both the live verification and a
  separate historical verification;
* the live scan switches the selected trust version while scanning (via the
  single-signature loop), while every group scan pins one trust version for
  its whole duration and later calls may use a rotated version;
* list order is swapped and both the single-signature and whole-group entry
  points are accepted;
* the actually used signing key, the allowance reason and the policy version
  are checked, distinguishing:
    1. a retired generation-1 signature that only the old historical trust
       version approves (still cryptographically verifiable);
    2. a valid generation-3 signature signed by the current approved new key;
    3. a generation-2 signature whose key is approved but whose RRSIG time
       window has expired;
* the naive combination that first calls the original short-circuiting group
  validation and then labels only the first passing result is shown to omit
  the later live-usable signature; the full per-signature report makes that
  conclusion omission detectable.

All material is generated locally with temporary test keys; no network use.
"""

from dataclasses import dataclass
from datetime import datetime, timezone

import pytest

import dns.dnssec as dnssec
import dns.name
import dns.rrset

try:  # pragma: no cover - import guard mirrors tests/test_dnssec.py
    from cryptography.hazmat.primitives.asymmetric import ed25519
except ImportError:  # pragma: no cover
    ed25519 = None

pytestmark = pytest.mark.skipif(
    not dnssec._have_pyca or ed25519 is None,
    reason="Python cryptography with ED25519 support is required",
)

# Fixed validation clock (2026-12-02 UTC), so signature windows are stable.
NOW = int(datetime(2026, 12, 2, tzinfo=timezone.utc).timestamp())
DAY = 86400

ALPHA = "alpha.test."
BETA = "beta.test."

HISTORY_VERSION = "trust-history-2026-01-v1"
LIVE_V2_VERSION = "trust-live-2026-03-v2"
LIVE_V3_VERSION = "trust-live-2026-06-v3"
LABELED_POLICY_VERSION = "zone-algorithm-policy-v1"
DENY_ED25519_POLICY_VERSION = "deny-ed25519-v1"

# Per generation: (inception offset in days from NOW, expiration offset).
# gen 1: retired key, signature still inside its window at NOW.
# gen 2: rotation-era approved key, signature already expired at NOW.
# gen 3: newest post-rotation key, signature valid at NOW.
WINDOWS = {
    1: (-2, 30),
    2: (-120, -10),
    3: (-2, 60),
}


@dataclass
class ZoneScenario:
    """One local zone with three key generations and three RRSIGs."""

    zone_text: str
    address: str
    zone: dns.name.Name
    rrset: dns.rrset.RRset
    keys: dict
    private_keys: list
    dnskeys: list
    sigs: dict
    order: list
    sigset: dns.rrset.RRset

    def tag(self, generation: int) -> int:
        return self.dnskeys[generation - 1].key_id()

    def fingerprint(self, generation: int) -> str:
        return dnssec.key_fingerprint(self.dnskeys[generation - 1])


def _build_zone(zone_text: str, address: str) -> ZoneScenario:
    zone = dns.name.from_text(zone_text)
    rrset = dns.rrset.from_text(zone, 300, "IN", "A", address)

    private_keys = []
    dnskeys = []
    for _ in range(3):
        private_key = ed25519.Ed25519PrivateKey.generate()
        dnskey = dnssec.make_dnskey(private_key.public_key(), dnssec.Algorithm.ED25519)
        private_keys.append(private_key)
        dnskeys.append(dnskey)

    keys = {zone: dns.rrset.from_rdata(zone, 3600, *dnskeys)}

    sigs = {}
    for generation in (1, 2, 3):
        inception_days, expiration_days = WINDOWS[generation]
        sigs[generation] = dnssec.sign(
            rrset,
            private_keys[generation - 1],
            zone,
            dnskeys[generation - 1],
            inception=NOW + inception_days * DAY,
            expiration=NOW + expiration_days * DAY,
        )

    order = [sigs[1], sigs[2], sigs[3]]
    sigset = dns.rrset.from_rdata(zone, 300, *order)

    return ZoneScenario(
        zone_text=zone_text,
        address=address,
        zone=zone,
        rrset=rrset,
        keys=keys,
        private_keys=private_keys,
        dnskeys=dnskeys,
        sigs=sigs,
        order=order,
        sigset=sigset,
    )


@dataclass
class TrustScenario:
    zones: dict
    tv_history: dnssec.TrustVersion
    tv_live_v2: dnssec.TrustVersion
    tv_live_v3: dnssec.TrustVersion
    view: dnssec.RotationTrust
    labeled_policy: dnssec.Policy
    deny_ed25519_policy: dnssec.Policy

    def bindings(self, generation: int, reason: str) -> list:
        return [
            dnssec.ApprovedKey.from_dnskey(
                zone_scn.zone,
                zone_scn.dnskeys[generation - 1],
                reason=reason,
            )
            for zone_scn in self.zones.values()
        ]


@pytest.fixture
def scn() -> TrustScenario:
    zones = {
        ALPHA: _build_zone(ALPHA, "192.0.2.1"),
        BETA: _build_zone(BETA, "192.0.2.2"),
    }

    tv_history = dnssec.TrustVersion(
        HISTORY_VERSION,
        [
            dnssec.ApprovedKey.from_dnskey(
                zs.zone, zs.dnskeys[0], reason="historical-recheck"
            )
            for zs in zones.values()
        ],
        label="retired generation-1 keys kept for historical re-checks",
    )
    tv_live_v2 = dnssec.TrustVersion(
        LIVE_V2_VERSION,
        [
            dnssec.ApprovedKey.from_dnskey(
                zs.zone, zs.dnskeys[1], reason="current-live"
            )
            for zs in zones.values()
        ],
        label="rotation approved generation-2 keys for live publishing",
    )
    tv_live_v3 = dnssec.TrustVersion(
        LIVE_V3_VERSION,
        [
            dnssec.ApprovedKey.from_dnskey(
                zs.zone, zs.dnskeys[1], reason="rotation-overlap"
            )
            for zs in zones.values()
        ]
        + [
            dnssec.ApprovedKey.from_dnskey(
                zs.zone, zs.dnskeys[2], reason="current-live"
            )
            for zs in zones.values()
        ],
        label="generation-3 keys approved after the rotation",
    )

    view = dnssec.RotationTrust(
        [tv_history, tv_live_v2, tv_live_v3],
        current=LIVE_V2_VERSION,
    )

    labeled_policy = dnssec.SimpleDeny(
        set(), set(), set(), set(), version=LABELED_POLICY_VERSION
    )
    deny_ed25519_policy = dnssec.SimpleDeny(
        set(),
        {dnssec.Algorithm.ED25519},
        set(),
        set(),
        version=DENY_ED25519_POLICY_VERSION,
    )

    return TrustScenario(
        zones=zones,
        tv_history=tv_history,
        tv_live_v2=tv_live_v2,
        tv_live_v3=tv_live_v3,
        view=view,
        labeled_policy=labeled_policy,
        deny_ed25519_policy=deny_ed25519_policy,
    )


def alpha(scn: TrustScenario) -> ZoneScenario:
    return scn.zones[ALPHA]


def beta(scn: TrustScenario) -> ZoneScenario:
    return scn.zones[BETA]


# ---------------------------------------------------------------------------
# Backwards compatibility: without a trust view the historic paths are unchanged
# ---------------------------------------------------------------------------


def test_legacy_paths_remain_short_circuit_and_raise(scn: TrustScenario) -> None:
    zs = alpha(scn)

    # Default (trust=None) group and single-signature entries return None on
    # the first cryptographically valid signature in scan order (gen 1).
    assert dnssec.validate(zs.rrset, zs.sigset, zs.keys, now=NOW) is None
    assert dnssec.validate_rrsig(zs.rrset, zs.sigs[1], zs.keys, now=NOW) is None
    assert (
        dnssec.validate_rrsig(zs.rrset, zs.sigs[3], zs.keys, now=NOW, trust=None)
        is None
    )

    # The expired generation-2 signature still raises through the legacy path.
    with pytest.raises(dnssec.ValidationFailure, match="expired"):
        dnssec.validate_rrsig(zs.rrset, zs.sigs[2], zs.keys, now=NOW)

    # A signer with no key record is an unknown key.
    with pytest.raises(dnssec.ValidationFailure, match="unknown key"):
        dnssec.validate_rrsig(zs.rrset, zs.sigs[1], {}, now=NOW)

    # A DNSKEY set that exists but has no matching tag/algorithm candidate
    # follows the legacy "verify failure" outcome in the report path too.
    tag_mismatch = zs.sigs[1].replace(key_tag=0xFFFF)
    with pytest.raises(dnssec.ValidationFailure, match="verify failure"):
        dnssec.validate_rrsig(zs.rrset, tag_mismatch, zs.keys, now=NOW)
    mismatch_verdict = dnssec.evaluate_rrsig(
        zs.rrset, tag_mismatch, zs.keys, now=NOW, trust=scn.tv_live_v3
    )
    assert mismatch_verdict.status == dnssec.TRUST_STATUS_VERIFY_FAILED
    assert mismatch_verdict.key is None


def test_trust_api_surface_is_exported(scn: TrustScenario) -> None:
    assert dnssec.TrustView is dnssec.RotationTrust
    for name in (
        "RotationTrust",
        "TrustVersion",
        "ApprovedKey",
        "SignatureVerdict",
        "TrustValidationResult",
        "evaluate_rrsig",
        "scan_rrsigs",
        "key_fingerprint",
    ):
        assert hasattr(dnssec, name)


# ---------------------------------------------------------------------------
# Historical request: the identical signature set, pinned old trust version
# ---------------------------------------------------------------------------


def test_historical_verification_approves_only_retired_generation(
    scn: TrustScenario,
) -> None:
    for zs in scn.zones.values():
        result = dnssec.scan_rrsigs(
            zs.rrset, zs.sigset, zs.keys, now=NOW, trust=scn.tv_history
        )

        assert result.ok is True
        assert result.trust_version == HISTORY_VERSION
        assert result.policy_version == dnssec.default_policy.version

        selected = result.selected
        assert selected is not None
        assert selected.rrsig is zs.sigs[1]
        assert selected.status == dnssec.TRUST_STATUS_APPROVED
        assert selected.approval == dnssec.TRUST_APPROVAL_APPROVED
        # The approval is bound to the exact key that verified the signature.
        assert selected.key is not None
        assert selected.key.key_id() == zs.tag(1)
        assert dnssec.key_fingerprint(selected.key) == zs.fingerprint(1)
        assert selected.binding is not None
        assert selected.binding.reason == "historical-recheck"
        assert selected.binding.owner == zs.zone
        assert selected.trust_version == HISTORY_VERSION
        assert selected.policy_version == dnssec.default_policy.version

        by_generation = {
            index + 1: verdict for index, verdict in enumerate(result.verdicts)
        }
        # gen 2: approved key in the live view, but this old version does not
        # even claim it; the signature itself is expired at the fixed clock.
        gen2 = by_generation[2]
        assert gen2.status == dnssec.TRUST_STATUS_EXPIRED
        assert gen2.verified is False
        assert gen2.claimed_key is not None
        assert gen2.claimed_key.key_id() == zs.tag(2)
        assert gen2.claimed_binding is None

        # gen 3 verifies cryptographically but the historical version never
        # approved the newest key.
        gen3 = by_generation[3]
        assert gen3.status == dnssec.TRUST_STATUS_VERIFIED_NOT_APPROVED
        assert gen3.verified is True
        assert gen3.approval == dnssec.TRUST_APPROVAL_DENIED
        assert gen3.key is not None
        assert dnssec.key_fingerprint(gen3.key) == zs.fingerprint(3)
        assert gen3.binding is None

        # The single-signature entry agrees with the group report.
        single_old = dnssec.validate_rrsig(
            zs.rrset, zs.sigs[1], zs.keys, now=NOW, trust=scn.tv_history
        )
        assert isinstance(single_old, dnssec.SignatureVerdict)
        assert single_old.accepted is True
        assert single_old.key is not None
        assert single_old.key.key_id() == zs.tag(1)

        single_new = dnssec.evaluate_rrsig(
            zs.rrset, zs.sigs[3], zs.keys, now=NOW, trust=scn.tv_history
        )
        assert single_new.status == dnssec.TRUST_STATUS_VERIFIED_NOT_APPROVED


def test_two_requests_read_exactly_the_same_signature_set(scn: TrustScenario) -> None:
    zs = alpha(scn)

    historical = dnssec.scan_rrsigs(
        zs.rrset, zs.sigset, zs.keys, now=NOW, trust=scn.tv_history
    )
    live_after_rotation = dnssec.scan_rrsigs(
        zs.rrset, zs.sigset, zs.keys, now=NOW, trust=scn.tv_live_v3
    )

    # Both requests were handed the same RRSIG objects in the same order.
    hist_sigs = [verdict.rrsig for verdict in historical.verdicts]
    live_sigs = [verdict.rrsig for verdict in live_after_rotation.verdicts]
    assert hist_sigs == zs.order
    assert live_sigs == zs.order
    assert all(h is l for h, l in zip(hist_sigs, live_sigs, strict=True))

    # And the on-wire signature sets are byte-identical as well.
    hist_wire = [sig.to_wire() for sig in hist_sigs]
    live_wire = [sig.to_wire() for sig in live_sigs]
    assert hist_wire == live_wire


# ---------------------------------------------------------------------------
# Live scan: the earlier verifiable old signature must not mask the new one
# ---------------------------------------------------------------------------


def test_live_group_scan_skips_unapproved_old_and_expired_and_finds_new(
    scn: TrustScenario,
) -> None:
    zs = alpha(scn)

    # The live view starts at version v2, which approves only generation 2
    # (whose signature is expired); generation 3 is not approved yet.
    assert scn.view.current_version == LIVE_V2_VERSION
    before_rotation = dnssec.scan_rrsigs(
        zs.rrset, zs.sigset, zs.keys, now=NOW, trust=scn.view
    )

    assert before_rotation.trust_version == LIVE_V2_VERSION
    assert before_rotation.ok is False
    assert before_rotation.selected is None

    gen1, gen2, gen3 = before_rotation.verdicts
    assert gen1.status == dnssec.TRUST_STATUS_VERIFIED_NOT_APPROVED
    assert gen1.verified is True
    assert gen1.approval == dnssec.TRUST_APPROVAL_DENIED
    assert gen1.key is not None
    assert dnssec.key_fingerprint(gen1.key) == zs.fingerprint(1)
    assert gen1.reason == "key_not_approved"

    # Explicit distinction: the generation-2 key IS approved by the current
    # live version, but its RRSIG has expired, so it is not accepted.
    assert gen2.status == dnssec.TRUST_STATUS_EXPIRED
    assert gen2.claimed_binding is not None
    assert gen2.claimed_binding.reason == "current-live"
    assert gen2.claimed_binding.key_id == zs.tag(2)

    assert gen3.status == dnssec.TRUST_STATUS_VERIFIED_NOT_APPROVED
    assert gen3.verified is True
    assert gen3.key is not None
    assert dnssec.key_fingerprint(gen3.key) == zs.fingerprint(3)

    # Rotate the view to v3, approving the generation-3 key. The very same
    # signature set now yields the live-usable generation-3 signature.
    scn.view.rotate(LIVE_V3_VERSION)
    after_rotation = dnssec.scan_rrsigs(
        zs.rrset, zs.sigset, zs.keys, now=NOW, trust=scn.view
    )

    assert after_rotation.trust_version == LIVE_V3_VERSION
    assert after_rotation.ok is True
    selected = after_rotation.selected
    assert selected is not None
    assert selected.rrsig is zs.sigs[3]
    assert selected.status == dnssec.TRUST_STATUS_APPROVED
    assert selected.key is not None
    assert dnssec.key_fingerprint(selected.key) == zs.fingerprint(3)
    assert selected.binding is not None
    assert selected.binding.reason == "current-live"
    assert selected.reason == "current-live"

    # The earlier report is a frozen conclusion pinned to v2 and is not
    # rewritten by the later rotation.
    assert before_rotation.trust_version == LIVE_V2_VERSION
    assert before_rotation.selected is None
    assert all(v.trust_version == LIVE_V2_VERSION for v in before_rotation.verdicts)

    # The extended whole-group entry point returns the same rich result.
    via_validate = dnssec.validate(
        zs.rrset, zs.sigset, zs.keys, now=NOW, trust=scn.view
    )
    assert isinstance(via_validate, dnssec.TrustValidationResult)
    assert via_validate.selected is not None
    assert via_validate.selected.rrsig is zs.sigs[3]


def test_mid_scan_trust_switch_affects_only_later_single_signature_calls(
    scn: TrustScenario,
) -> None:
    zs = alpha(scn)
    verdicts = []

    # The service scans the signature set one signature at a time through the
    # single-signature entry; the governance rotation lands between sig 2
    # and sig 3.
    for index, signature in enumerate(zs.order):
        verdict = dnssec.validate_rrsig(
            zs.rrset, signature, zs.keys, now=NOW, trust=scn.view
        )
        assert isinstance(verdict, dnssec.SignatureVerdict)
        verdicts.append(verdict)
        if index == 1:
            scn.view.rotate(LIVE_V3_VERSION)

    first, second, third = verdicts
    assert first.trust_version == LIVE_V2_VERSION
    assert first.status == dnssec.TRUST_STATUS_VERIFIED_NOT_APPROVED
    assert first.key is not None and first.key.key_id() == zs.tag(1)

    assert second.trust_version == LIVE_V2_VERSION
    assert second.status == dnssec.TRUST_STATUS_EXPIRED

    # The new generation approval only takes effect for the subsequent
    # verification call.
    assert third.trust_version == LIVE_V3_VERSION
    assert third.status == dnssec.TRUST_STATUS_APPROVED
    assert third.accepted is True
    assert third.key is not None and third.key.key_id() == zs.tag(3)
    assert third.binding is not None and third.binding.reason == "current-live"


class _RecordingTrust(dnssec.RotationTrust):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.select_calls = 0

    def select(self, version=None):  # type: ignore[override]
        self.select_calls += 1
        return super().select(version)


def test_group_scan_pins_one_trust_version_for_whole_scan(scn: TrustScenario) -> None:
    zs = beta(scn)
    recording = _RecordingTrust(
        [scn.tv_history, scn.tv_live_v2, scn.tv_live_v3],
        current=LIVE_V2_VERSION,
    )

    first_scan = dnssec.scan_rrsigs(
        zs.rrset, zs.sigset, zs.keys, now=NOW, trust=recording
    )
    assert recording.select_calls == 1
    assert first_scan.trust_version == LIVE_V2_VERSION
    assert all(v.trust_version == LIVE_V2_VERSION for v in first_scan.verdicts)

    # A later verification may adopt the rotated version.
    recording.rotate(LIVE_V3_VERSION)
    second_scan = dnssec.scan_rrsigs(
        zs.rrset, zs.sigset, zs.keys, now=NOW, trust=recording
    )
    assert recording.select_calls == 2
    assert second_scan.trust_version == LIVE_V3_VERSION
    assert all(v.trust_version == LIVE_V3_VERSION for v in second_scan.verdicts)
    assert second_scan.selected is not None
    assert second_scan.selected.key is not None
    assert second_scan.selected.key.key_id() == zs.tag(3)

    # Passing an immutable TrustVersion directly pins exactly that version.
    pinned = dnssec.scan_rrsigs(
        zs.rrset, zs.sigset, zs.keys, now=NOW, trust=scn.tv_history
    )
    assert pinned.trust_version == HISTORY_VERSION
    assert pinned.selected is not None
    assert pinned.selected.key is not None
    assert pinned.selected.key.key_id() == zs.tag(1)


# ---------------------------------------------------------------------------
# Order swaps: both entry points must give the governance-driven conclusion
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("order_generations", ([1, 2, 3], [3, 2, 1], [2, 1, 3]))
def test_order_swap_group_and_single_entries(
    scn: TrustScenario, order_generations: list
) -> None:
    zs = alpha(scn)
    reordered = dns.rrset.from_rdata(
        zs.zone, 300, *[zs.sigs[generation] for generation in order_generations]
    )

    # Historical group entry always lands on generation 1 (the only key the
    # historical version approves), independent of list order.
    historical = dnssec.scan_rrsigs(
        zs.rrset, reordered, zs.keys, now=NOW, trust=scn.tv_history
    )
    assert historical.ok is True
    assert historical.selected is not None
    assert historical.selected.rrsig is zs.sigs[1]
    assert historical.selected.key is not None
    assert historical.selected.key.key_id() == zs.tag(1)

    # Live group entry (v3) always lands on the valid generation-3 key; the
    # expired generation-2 signature and the unapproved generation-1 sig do
    # not short-circuit the trust-aware scan.
    live = dnssec.scan_rrsigs(
        zs.rrset, reordered, zs.keys, now=NOW, trust=scn.tv_live_v3
    )
    assert live.ok is True
    assert live.selected is not None
    assert live.selected.rrsig is zs.sigs[3]
    assert live.selected.key is not None
    assert live.selected.key.key_id() == zs.tag(3)

    # Single-signature entry, checked per generation under the live version.
    single_outcomes = {
        generation: dnssec.evaluate_rrsig(
            zs.rrset, zs.sigs[generation], zs.keys, now=NOW, trust=scn.tv_live_v3
        )
        for generation in (1, 2, 3)
    }
    assert single_outcomes[1].status == dnssec.TRUST_STATUS_VERIFIED_NOT_APPROVED
    assert single_outcomes[2].status == dnssec.TRUST_STATUS_EXPIRED
    assert single_outcomes[2].claimed_binding is not None
    assert single_outcomes[3].status == dnssec.TRUST_STATUS_APPROVED

    # The legacy short-circuit entry is order-sensitive: its first passing
    # signature is simply the first time-valid signature in the list.
    first_legacy_pass = None
    for generation in order_generations:
        try:
            dnssec.validate_rrsig(zs.rrset, zs.sigs[generation], zs.keys, now=NOW)
        except dnssec.ValidationFailure:
            continue
        first_legacy_pass = generation
        break
    expected_first = next(
        generation for generation in order_generations if generation != 2
    )
    assert first_legacy_pass == expected_first


# ---------------------------------------------------------------------------
# Two independent local zones with their own keys
# ---------------------------------------------------------------------------


def test_two_zones_bind_their_own_keys(scn: TrustScenario) -> None:
    alpha_z = alpha(scn)
    beta_z = beta(scn)

    assert len(scn.tv_history.approvals) == 2
    assert len(scn.tv_live_v2.approvals) == 2
    assert len(scn.tv_live_v3.approvals) == 4

    for zs, expected_generation in ((alpha_z, 3), (beta_z, 3)):
        result = dnssec.scan_rrsigs(
            zs.rrset, zs.sigset, zs.keys, now=NOW, trust=scn.tv_live_v3
        )
        assert result.ok is True
        selected = result.selected
        assert selected is not None
        assert selected.rrsig.signer == zs.zone
        assert selected.key is not None
        assert selected.key.key_id() == zs.tag(expected_generation)
        assert dnssec.key_fingerprint(selected.key) == zs.fingerprint(
            expected_generation
        )
        assert selected.binding is not None
        assert selected.binding.owner == zs.zone

        historical = dnssec.scan_rrsigs(
            zs.rrset, zs.sigset, zs.keys, now=NOW, trust=scn.tv_history
        )
        assert historical.selected is not None
        assert historical.selected.key is not None
        assert historical.selected.key.key_id() == zs.tag(1)

    # The two zones use distinct public keys; fingerprints never alias.
    assert alpha_z.fingerprint(3) != beta_z.fingerprint(3)
    alpha_binding = scn.tv_live_v3.binding_for(alpha_z.zone, alpha_z.dnskeys[2])
    beta_binding = scn.tv_live_v3.binding_for(beta_z.zone, beta_z.dnskeys[2])
    assert alpha_binding is not None and beta_binding is not None
    assert alpha_binding.owner == alpha_z.zone
    assert beta_binding.owner == beta_z.zone

    # An approval registered for the other zone does not match.
    cross = scn.tv_live_v3.binding_for(beta_z.zone, alpha_z.dnskeys[2])
    assert cross is None


# ---------------------------------------------------------------------------
# Approval is bound to the exact public key, not just the key tag
# ---------------------------------------------------------------------------


def test_approval_requires_exact_public_key(scn: TrustScenario) -> None:
    zs = alpha(scn)

    wrong_fingerprint = dnssec.TrustVersion(
        "trust-bogus-binding",
        [
            dnssec.ApprovedKey(
                owner=zs.zone,
                key_id=zs.tag(1),
                algorithm=int(dnssec.Algorithm.ED25519),
                fingerprint="0" * 64,
                reason="stale-tag-only",
            )
        ],
    )
    verdict = dnssec.evaluate_rrsig(
        zs.rrset, zs.sigs[1], zs.keys, now=NOW, trust=wrong_fingerprint
    )
    # The signature still verifies against the real generation-1 key...
    assert verdict.verified is True
    assert verdict.key is not None
    assert dnssec.key_fingerprint(verdict.key) == zs.fingerprint(1)
    # ...but the tag-only/fingerprint-mismatched approval does not bind.
    assert verdict.status == dnssec.TRUST_STATUS_VERIFIED_NOT_APPROVED
    assert verdict.approval == dnssec.TRUST_APPROVAL_DENIED
    assert verdict.binding is None

    # An approval under the wrong owner name likewise never matches.
    wrong_owner = dnssec.TrustVersion(
        "trust-wrong-owner",
        [
            dnssec.ApprovedKey.from_dnskey(
                beta(scn).zone, zs.dnskeys[0], reason="wrong-zone"
            )
        ],
    )
    verdict_owner = dnssec.evaluate_rrsig(
        zs.rrset, zs.sigs[1], zs.keys, now=NOW, trust=wrong_owner
    )
    assert verdict_owner.status == dnssec.TRUST_STATUS_VERIFIED_NOT_APPROVED


# ---------------------------------------------------------------------------
# Existing algorithm policy and signature validity checks stay in force
# ---------------------------------------------------------------------------


def test_algorithm_policy_and_time_window_are_preserved(scn: TrustScenario) -> None:
    zs = alpha(scn)

    # A labeled permissive policy is propagated into every verdict.
    allowed = dnssec.scan_rrsigs(
        zs.rrset,
        zs.sigset,
        zs.keys,
        now=NOW,
        policy=scn.labeled_policy,
        trust=scn.tv_live_v3,
    )
    assert allowed.policy_version == LABELED_POLICY_VERSION
    assert allowed.selected is not None
    assert allowed.selected.policy_version == LABELED_POLICY_VERSION
    assert allowed.selected.key is not None
    assert allowed.selected.key.key_id() == zs.tag(3)

    # An ED25519-denying algorithm policy blocks every ED25519 candidate even
    # though the trust view approves the keys.
    denied = dnssec.scan_rrsigs(
        zs.rrset,
        zs.sigset,
        zs.keys,
        now=NOW,
        policy=scn.deny_ed25519_policy,
        trust=scn.tv_live_v3,
    )
    assert denied.policy_version == DENY_ED25519_POLICY_VERSION
    assert denied.ok is False
    statuses = {verdict.rrsig.key_tag: verdict.status for verdict in denied.verdicts}
    assert statuses[zs.tag(1)] == dnssec.TRUST_STATUS_POLICY_DENIED
    assert statuses[zs.tag(3)] == dnssec.TRUST_STATUS_POLICY_DENIED
    # The time window is evaluated with the same precedence as the legacy
    # path, so the already-expired generation-2 signature reports expired.
    assert statuses[zs.tag(2)] == dnssec.TRUST_STATUS_EXPIRED

    with pytest.raises(dnssec.ValidationFailure):
        dnssec.validate_rrsig(
            zs.rrset,
            zs.sigs[3],
            zs.keys,
            now=NOW,
            policy=scn.deny_ed25519_policy,
        )

    # Moving the clock past every signature window yields only expired
    # verdicts and never an approval.
    far_future = NOW + 121 * DAY
    all_expired = dnssec.scan_rrsigs(
        zs.rrset, zs.sigset, zs.keys, now=far_future, trust=scn.tv_live_v3
    )
    assert all_expired.ok is False
    assert all(v.status == dnssec.TRUST_STATUS_EXPIRED for v in all_expired.verdicts)


# ---------------------------------------------------------------------------
# The naive short-circuit + post-hoc label combination must expose omission
# ---------------------------------------------------------------------------


def _naive_short_circuit_then_label(
    zs: ZoneScenario, trust_version: dnssec.TrustVersion
) -> tuple:
    """Model the old integration pattern.

    1. Call the original short-circuiting whole-group ``validate`` (which
       returns as soon as any signature cryptographically verifies);
    2. re-discover the first passing single signature in list order;
    3. attach an approval label to that first passing result only.
    """

    dnssec.validate(zs.rrset, zs.sigset, zs.keys, now=NOW)

    first_passing = None
    for signature in zs.order:
        try:
            dnssec.validate_rrsig(zs.rrset, signature, zs.keys, now=NOW)
        except dnssec.ValidationFailure:
            continue
        first_passing = signature
        break
    assert first_passing is not None

    label = dnssec.evaluate_rrsig(
        zs.rrset, first_passing, zs.keys, now=NOW, trust=trust_version
    )
    return first_passing, label


def test_naive_short_circuit_labeling_detects_conclusion_omission(
    scn: TrustScenario,
) -> None:
    for zs in scn.zones.values():
        # The canonical list starts with the verifiable retired gen-1 sig.
        first_sig, naive_label = _naive_short_circuit_then_label(zs, scn.tv_live_v3)

        # The legacy short-circuit lands on the earlier old signature...
        assert first_sig is zs.sigs[1]
        assert first_sig.key_tag == zs.tag(1)
        # ...and labeling only that result against the current live trust
        # version yields "verified but not approved": the naive combined
        # conclusion would reject the live release.
        assert naive_label.status == dnssec.TRUST_STATUS_VERIFIED_NOT_APPROVED
        assert naive_label.approval == dnssec.TRUST_APPROVAL_DENIED
        assert naive_label.key is not None
        assert dnssec.key_fingerprint(naive_label.key) == zs.fingerprint(1)

        # The trust-aware whole-group scan of the exact same signature set
        # evaluates every signature and finds the later live-usable gen-3.
        full = dnssec.scan_rrsigs(
            zs.rrset, zs.sigset, zs.keys, now=NOW, trust=scn.tv_live_v3
        )
        assert full.selected is not None
        assert full.selected.rrsig is zs.sigs[3]

        # Omission detector: the naive pipeline inspected only the first
        # passing signature; every accepted verdict in the full report whose
        # RRSIG was not inspected is a conclusion the naive combination
        # missed. The combined use case must identify this gap.
        inspected = {id(first_sig)}
        omitted = [
            verdict
            for verdict in full.verdicts
            if verdict.accepted and id(verdict.rrsig) not in inspected
        ]
        assert len(omitted) == 1
        assert omitted[0].rrsig is zs.sigs[3]
        assert omitted[0].key is not None
        assert omitted[0].key.key_id() == zs.tag(3)
        assert omitted[0].binding is not None
        assert omitted[0].binding.reason == "current-live"

        # The same naive pattern against the historical version labels the
        # old first signature as allowed -- which is correct for historical
        # re-checks but demonstrates why the live path needs the
        # approval-aware scan rather than the legacy short-circuit.
        hist_first, hist_label = _naive_short_circuit_then_label(zs, scn.tv_history)
        assert hist_first is zs.sigs[1]
        assert hist_label.status == dnssec.TRUST_STATUS_APPROVED
        assert hist_label.binding is not None
        assert hist_label.binding.reason == "historical-recheck"


def test_naive_label_without_trust_view_matches_legacy_success(
    scn: TrustScenario,
) -> None:
    zs = alpha(scn)
    verdict = dnssec.evaluate_rrsig(zs.rrset, zs.sigs[1], zs.keys, now=NOW)
    assert verdict.status == dnssec.TRUST_STATUS_VERIFIED
    assert verdict.verified is True
    assert verdict.approval == dnssec.TRUST_APPROVAL_NOT_CHECKED
    assert verdict.trust_version is None
    assert verdict.key is not None
    assert verdict.key.key_id() == zs.tag(1)


def test_verdict_reports_cover_time_and_clock_edge_outcomes(
    scn: TrustScenario,
) -> None:
    zs = alpha(scn)

    # An RRSIG claiming to cover a different RR type is a cover mismatch
    # before any key or time consideration.
    wrong_cover = zs.sigs[1].replace(type_covered=dns.rdatatype.NS)
    cover_verdict = dnssec.evaluate_rrsig(
        zs.rrset, wrong_cover, zs.keys, now=NOW, trust=scn.tv_live_v3
    )
    assert cover_verdict.status == dnssec.TRUST_STATUS_COVER_MISMATCH
    assert cover_verdict.verified is False
    assert cover_verdict.accepted is False

    # A signature whose inception is in the future at the validation clock
    # is reported as not-yet-valid (the legacy entry still raises).
    future_sig = dnssec.sign(
        zs.rrset,
        zs.private_keys[0],
        zs.zone,
        zs.dnskeys[0],
        inception=NOW + 10 * DAY,
        expiration=NOW + 40 * DAY,
    )
    future_verdict = dnssec.evaluate_rrsig(
        zs.rrset, future_sig, zs.keys, now=NOW, trust=scn.tv_history
    )
    assert future_verdict.status == dnssec.TRUST_STATUS_NOT_YET_VALID
    with pytest.raises(dnssec.ValidationFailure, match="not yet valid"):
        dnssec.validate_rrsig(zs.rrset, future_sig, zs.keys, now=NOW)

    # A non-finite clock is rejected with the same invalid-time outcome.
    bad_clock = dnssec.evaluate_rrsig(
        zs.rrset, zs.sigs[1], zs.keys, now=float("nan"), trust=scn.tv_history
    )
    assert bad_clock.status == dnssec.TRUST_STATUS_INVALID_TIME
    with pytest.raises(dnssec.ValidationFailure, match="invalid validation time"):
        dnssec.validate_rrsig(zs.rrset, zs.sigs[1], zs.keys, now=float("inf"))

    # The RotationTrust constructor also accepts a mapping of versions.
    mapping_view = dnssec.RotationTrust(
        {
            scn.tv_history.version: scn.tv_history,
            scn.tv_live_v3.version: scn.tv_live_v3,
        },
        current=scn.tv_history.version,
    )
    mapping_result = dnssec.scan_rrsigs(
        zs.rrset, zs.sigset, zs.keys, now=NOW, trust=mapping_view
    )
    assert mapping_result.trust_version == HISTORY_VERSION
    assert mapping_result.selected is not None
    assert mapping_result.selected.key is not None
    assert mapping_result.selected.key.key_id() == zs.tag(1)

    # An unknown trust version id on a view is a caller error, not a silent
    # downgrade to another version.
    partial_view = dnssec.RotationTrust([scn.tv_history], current=HISTORY_VERSION)
    with pytest.raises(dnssec.ValidationFailure, match="unknown trust version"):
        partial_view.rotate("does-not-exist")
    with pytest.raises(dnssec.ValidationFailure, match="unknown trust version"):
        partial_view.select("does-not-exist")

    # A trust argument of an unsupported type is a programming error.
    with pytest.raises(TypeError):
        dnssec.evaluate_rrsig(zs.rrset, zs.sigs[1], zs.keys, now=NOW, trust=12345)
    with pytest.raises(TypeError):
        dnssec.scan_rrsigs(
            zs.rrset, zs.sigset, zs.keys, now=NOW, trust="bare-version-id"
        )
