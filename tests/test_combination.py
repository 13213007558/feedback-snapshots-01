"""
Regression acceptance for launch combinations of entry-identity groups.

The fixtures are *real* locally minted certificates whose SANs are read with
the production :func:`extract_patterns`, so every candidate is judged through
the actual :meth:`ServiceID.verify` implementations rather than fakes.

The headline combination is one where a first-hit allocator that hands out
patterns one group at a time reports a solvable launch as infeasible.  The
backtracking solver finds the single human-listed allocation regardless of
group and SAN ordering.
"""

from __future__ import annotations

import datetime
import ipaddress
from itertools import permutations

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from service_identity.cryptography import (
    extract_patterns,
    verify_certificate_hostname,
    verify_certificate_ip_address,
)
from service_identity.exceptions import (
    DNSMismatch,
    VerificationError,
)
from service_identity.hazmat import (
    DNS_ID,
    SRV_ID,
    DNSPattern,
    IPAddress_ID,
    IPAddressPattern,
    SRVPattern,
)

from .combination import (
    BlockReason,
    GroupAssignment,
    GroupMode,
    IdentityGroup,
    UnsatisfiableConstraintsError,
    greedy_first_hit,
    pools_are_independent,
    solve_combination,
    verify_groups_independently,
)

# ---------------------------------------------------------------------------
# Local certificate factory
# ---------------------------------------------------------------------------

_ROOT_KEY = ec.generate_private_key(ec.SECP256R1())
_ROOT_NAME = x509.Name(
    [x509.NameAttribute(NameOID.COMMON_NAME, "launch-combo")]
)
_VALID_FROM = datetime.datetime(2024, 1, 1, tzinfo=datetime.timezone.utc)
_VALID_UNTIL = datetime.datetime(2030, 1, 1, tzinfo=datetime.timezone.utc)


def make_certificate(general_names):
    """
    Build a self-signed certificate carrying exactly *general_names* as SANs.

    The SAN order is preserved verbatim by ``extract_patterns`` which lets a
    test flip the certificate's identity order without changing its content.
    """
    return (
        x509.CertificateBuilder()
        .subject_name(_ROOT_NAME)
        .issuer_name(_ROOT_NAME)
        .public_key(_ROOT_KEY.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_VALID_FROM)
        .not_valid_after(_VALID_UNTIL)
        .add_extension(
            x509.SubjectAlternativeName(general_names), critical=False
        )
        .sign(_ROOT_KEY, hashes.SHA256())
    )


WILDCARD = x509.DNSName("*.svc.example.com")
BACKUP = x509.DNSName("backup.svc.example.com")
MGMT_IP = x509.IPAddress(ipaddress.ip_address("10.0.0.5"))
SIP_URI = x509.UniformResourceIdentifier("sip:hotline.example.com")


@pytest.fixture()
def wildcard_first_patterns():
    """Patterns with the shared wildcard identity listed before the alias."""
    cert = make_certificate([WILDCARD, BACKUP, MGMT_IP, SIP_URI])
    return extract_patterns(cert)


@pytest.fixture()
def wildcard_last_patterns():
    """The same identities, with the wildcard moved to the last SAN slot."""
    cert = make_certificate([BACKUP, MGMT_IP, SIP_URI, WILDCARD])
    return extract_patterns(cert)


@pytest.fixture()
def wildcard_only_patterns():
    """A certificate whose only DNS identity is the contested wildcard."""
    cert = make_certificate([WILDCARD])
    return extract_patterns(cert)


# ---------------------------------------------------------------------------
# Groups under test
# ---------------------------------------------------------------------------

EDGE_ALIASES = (
    DNS_ID("api.svc.example.com"),
    DNS_ID("backup.svc.example.com"),
)
PINNED_NAME = DNS_ID("api.svc.example.com")


def edge_group(*, allow_reuse=False):
    """Permissive group: any managed alias is acceptable."""
    return IdentityGroup(
        name="edge-any",
        mode=GroupMode.ANY_ALIAS,
        candidates=EDGE_ALIASES,
        allow_reuse=allow_reuse,
    )


def pin_group(*, allow_reuse=False):
    """Strict group: only one concrete name is accepted."""
    return IdentityGroup(
        name="pin-exact",
        mode=GroupMode.EXACT_NAME,
        candidates=[PINNED_NAME],
        allow_reuse=allow_reuse,
    )


# Human-listed feasible allocation for the headline combination.
EXPECTED_ALLOCATION = {
    "pin-exact": (PINNED_NAME, DNSPattern.from_bytes(b"*.svc.example.com")),
    "edge-any": (
        DNS_ID("backup.svc.example.com"),
        DNSPattern.from_bytes(b"backup.svc.example.com"),
    ),
}


class TestGreedyTrap:
    """
    A combination that any first-hit, per-entry allocator gets wrong.
    """

    @pytest.mark.parametrize(
        "patterns_fixture",
        ["wildcard_first_patterns", "wildcard_last_patterns"],
    )
    @pytest.mark.parametrize(
        "group_order",
        [[edge_group, pin_group], [pin_group, edge_group]],
    )
    def test_solver_finds_feasible_allocation(
        self, request, patterns_fixture, group_order
    ):
        """
        Backtracking reproduces the human-listed allocation for every
        permutation of group order and certificate identity order.
        """
        patterns = request.getfixturevalue(patterns_fixture)
        groups = [build() for build in group_order]

        assignments = solve_combination(groups, patterns)

        assert {
            assignment.group.name: (
                assignment.service_id,
                assignment.pattern,
            )
            for assignment in assignments
        } == EXPECTED_ALLOCATION
        assert all(not assignment.reused for assignment in assignments)

    def test_first_hit_greedy_misjudges_wildcard_first(
        self, wildcard_first_patterns
    ):
        """
        The permissive group grabs the wildcard first; the strict group then
        has nothing left and the greedy allocator reports a false failure.
        """
        groups = [edge_group(), pin_group()]

        _, failed = greedy_first_hit(groups, wildcard_first_patterns)

        assert [group.name for group in failed] == ["pin-exact"]

    def test_greedy_verdict_depends_on_group_order(self):
        """
        First-hit allocation is order-dependent: with the permissive group
        processed first it steals the wildcard and reports a false failure,
        while processing the strict group first succeeds for the identical
        certificate and constraints.  The SAN order does not rescue the greedy
        walk, because the permissive group's first candidate only matches the
        wildcard.
        """
        first_order = extract_patterns(make_certificate([WILDCARD, BACKUP]))
        last_order = extract_patterns(make_certificate([BACKUP, WILDCARD]))
        permissive_first = [edge_group(), pin_group()]
        strict_first = [pin_group(), edge_group()]

        for patterns in (first_order, last_order):
            _, failed = greedy_first_hit(permissive_first, patterns)
            assert [group.name for group in failed] == ["pin-exact"]
            assert greedy_first_hit(strict_first, patterns)[1] == []

    @pytest.mark.parametrize(
        "patterns_fixture",
        ["wildcard_first_patterns", "wildcard_last_patterns"],
    )
    def test_solver_is_order_invariant(self, request, patterns_fixture):
        """
        Every group permutation against either SAN order yields the same
        canonical assignments.
        """
        patterns = request.getfixturevalue(patterns_fixture)
        reference = solve_combination([edge_group(), pin_group()], patterns)

        for ordered_groups in permutations([pin_group(), edge_group()]):
            assert (
                solve_combination(list(ordered_groups), patterns) == reference
            )


class TestReuseControl:
    """
    Sharing one certificate identity across groups needs an explicit opt-in.
    """

    def test_reuse_denied_without_declaration(self, wildcard_only_patterns):
        """
        With only the wildcard present both groups want it; without a reuse
        declaration the strict group's identity is reported as occupied.
        """
        with pytest.raises(UnsatisfiableConstraintsError) as exc_info:
            solve_combination(
                [edge_group(), pin_group()], wildcard_only_patterns
            )

        failure = exc_info.value
        assert failure.group.name == "edge-any"
        reasons = {
            block.reason
            for verdict in failure.verdicts
            for block in verdict.blocks
        }
        assert reasons == {BlockReason.OCCUPIED}
        assert all(
            block.occupied_by.name == "pin-exact"
            for verdict in failure.verdicts
            for block in verdict.blocks
        )

    def test_reuse_allowed_when_both_groups_opt_in(
        self, wildcard_only_patterns
    ):
        """
        The same wildcard backs both groups once both explicitly allow reuse;
        every assignment is then flagged as reused.
        """
        assignments = solve_combination(
            [
                edge_group(allow_reuse=True),
                pin_group(allow_reuse=True),
            ],
            wildcard_only_patterns,
        )

        assert {assignment.group.name for assignment in assignments} == {
            "pin-exact",
            "edge-any",
        }
        assert [assignment.pattern.pattern for assignment in assignments] == [
            b"*.svc.example.com",
            b"*.svc.example.com",
        ]
        assert all(assignment.reused for assignment in assignments)

    def test_reuse_still_denied_if_one_group_silent(
        self, wildcard_only_patterns
    ):
        """
        Reuse requires every holder to opt in; one group staying on the
        historical default keeps the shared identity unavailable.
        """
        with pytest.raises(UnsatisfiableConstraintsError):
            solve_combination(
                [
                    edge_group(allow_reuse=True),
                    pin_group(allow_reuse=False),
                ],
                wildcard_only_patterns,
            )


class TestFailureLocalization:
    """
    The blocked group and the reason for every candidate are reported.
    """

    def test_type_mismatch_is_distinguished(self):
        """
        A DNS group against a URI-only certificate yields TYPE_MISMATCH with
        no concrete pattern, never a plain value mismatch.
        """
        cert = make_certificate([SIP_URI])
        patterns = extract_patterns(cert)
        group = IdentityGroup(
            name="dns-only",
            mode=GroupMode.EXACT_NAME,
            candidates=[DNS_ID("hotline.example.com")],
        )

        with pytest.raises(UnsatisfiableConstraintsError) as exc_info:
            solve_combination([group], patterns)

        failure = exc_info.value
        assert failure.group.name == "dns-only"
        (verdict,) = failure.verdicts
        assert verdict.matches == ()
        (block,) = verdict.blocks
        assert block.reason is BlockReason.TYPE_MISMATCH
        assert block.pattern is None

    def test_srv_type_isolation(self):
        """
        An SRV service ID never matches DNS patterns even when the host label
        is identical, and the mismatch is classified as a type mismatch.
        """
        cert = make_certificate([x509.DNSName("example.com")])
        patterns = extract_patterns(cert)
        group = IdentityGroup(
            name="srv-group",
            mode=GroupMode.EXACT_NAME,
            candidates=[SRV_ID("_xmpp.example.com")],
        )

        with pytest.raises(UnsatisfiableConstraintsError) as exc_info:
            solve_combination([group], patterns)

        (block,) = exc_info.value.verdicts[0].blocks
        assert block.reason is BlockReason.TYPE_MISMATCH
        assert SRV_ID("_xmpp.example.com").verify(
            SRVPattern.from_bytes(b"_xmpp.example.com")
        )

    def test_value_mismatch_is_distinguished(self):
        """
        A DNS pattern of the right type but a different domain yields
        NO_MATCH and keeps the offending pattern for inspection.
        """
        cert = make_certificate([x509.DNSName("host.other.example.net")])
        patterns = extract_patterns(cert)
        group = IdentityGroup(
            name="wrong-value",
            mode=GroupMode.EXACT_NAME,
            candidates=[DNS_ID("api.svc.example.com")],
        )

        with pytest.raises(UnsatisfiableConstraintsError) as exc_info:
            solve_combination([group], patterns)

        (block,) = exc_info.value.verdicts[0].blocks
        assert block.reason is BlockReason.NO_MATCH
        assert block.pattern == DNSPattern.from_bytes(
            b"host.other.example.net"
        )

    def test_occupied_pattern_points_at_holding_group(
        self, wildcard_only_patterns
    ):
        """
        The occupancy block identifies the group currently holding the only
        matching pattern.
        """
        with pytest.raises(UnsatisfiableConstraintsError) as exc_info:
            solve_combination(
                [pin_group(), edge_group()], wildcard_only_patterns
            )

        blocks = [
            block
            for verdict in exc_info.value.verdicts
            for block in verdict.blocks
        ]
        assert blocks
        assert all(block.reason is BlockReason.OCCUPIED for block in blocks)
        assert all(block.occupied_by is not None for block in blocks)


class TestSingleItemDelegation:
    """
    When the combination rules may start relying on single-item matching.
    """

    def test_disjoint_pools_delegate_to_verifier(self):
        """
        Groups whose reachable patterns never overlap are verified through the
        production verifier one at a time.
        """
        cert = make_certificate(
            [
                x509.DNSName("a.example.com"),
                x509.DNSName("b.example.org"),
            ]
        )
        patterns = extract_patterns(cert)
        groups = [
            IdentityGroup(
                "g1", GroupMode.EXACT_NAME, [DNS_ID("a.example.com")]
            ),
            IdentityGroup(
                "g2", GroupMode.EXACT_NAME, [DNS_ID("b.example.org")]
            ),
        ]

        assert pools_are_independent(groups, patterns) is True
        assert verify_groups_independently(groups, patterns) == {
            "g1": True,
            "g2": True,
        }

    def test_contending_pools_cannot_delegate(self, wildcard_first_patterns):
        """
        Shared reachability forces the backtracking solver and refuses to fall
        back to independent single-item verification.
        """
        groups = [edge_group(), pin_group()]

        assert pools_are_independent(groups, wildcard_first_patterns) is False
        with pytest.raises(ValueError, match="contend for a pattern"):
            verify_groups_independently(groups, wildcard_first_patterns)

    def test_independent_verifier_still_reports_mismatch(self):
        """
        On disjoint pools an unmatched name still raises the ordinary
        VerificationError from the single-item verifier.
        """
        cert = make_certificate([x509.DNSName("a.example.com")])
        patterns = extract_patterns(cert)
        groups = [
            IdentityGroup(
                "ok", GroupMode.EXACT_NAME, [DNS_ID("a.example.com")]
            ),
            IdentityGroup(
                "missing",
                GroupMode.EXACT_NAME,
                [DNS_ID("absent.example.net")],
            ),
        ]

        with pytest.raises(VerificationError) as exc_info:
            verify_groups_independently(groups, patterns)

        (error,) = exc_info.value.errors
        assert isinstance(error, DNSMismatch)


class TestConfigurationValidation:
    def test_exact_name_group_requires_single_candidate(self):
        """
        An exact-name group accepting several aliases is a configuration
        error rather than a silently permissive rule.
        """
        with pytest.raises(ValueError, match="must declare one name"):
            IdentityGroup(
                "bad",
                GroupMode.EXACT_NAME,
                [DNS_ID("a.example.com"), DNS_ID("b.example.com")],
            )

    def test_group_without_candidates_is_rejected(self):
        """
        A group that declares no entry identities cannot be allocated.
        """
        with pytest.raises(ValueError, match="no candidate identities"):
            IdentityGroup("empty", GroupMode.ANY_ALIAS, [])


class TestSingleIdentityBaseline:
    """
    Normal single-identity verification keeps working end to end.
    """

    def test_hostname_verification_passes(self):
        """
        The public hostname verifier accepts a name covered by the wildcard.
        """
        cert = make_certificate([WILDCARD, BACKUP, MGMT_IP, SIP_URI])

        verify_certificate_hostname(cert, "api.svc.example.com")

    def test_hostname_verification_failure_is_unchanged(self):
        """
        A name outside the wildcard domain still fails with a DNSMismatch.
        """
        cert = make_certificate([WILDCARD])

        with pytest.raises(VerificationError) as exc_info:
            verify_certificate_hostname(cert, "host.other.example.net")

        (error,) = exc_info.value.errors
        assert isinstance(error, DNSMismatch)

    def test_ip_identity_round_trip(self):
        """
        An IP entry identity is matched against the certificate's IP SAN.
        """
        cert = make_certificate([MGMT_IP])
        patterns = extract_patterns(cert)

        verify_certificate_ip_address(cert, "10.0.0.5")
        assert patterns == [IPAddressPattern(ipaddress.ip_address("10.0.0.5"))]
        assert IPAddress_ID("10.0.0.5").verify(patterns[0])

    def test_assignment_records_real_match(self):
        """
        A single exact-name group is assigned the concrete matching pattern
        when no wildcard competes for the same name.
        """
        cert = make_certificate([BACKUP])
        group = IdentityGroup(
            "single",
            GroupMode.EXACT_NAME,
            [DNS_ID("backup.svc.example.com")],
        )

        assignment = solve_combination([group], extract_patterns(cert))

        assert assignment == [
            GroupAssignment(
                group=group,
                service_id=DNS_ID("backup.svc.example.com"),
                pattern=DNSPattern.from_bytes(b"backup.svc.example.com"),
                reused=False,
            )
        ]
