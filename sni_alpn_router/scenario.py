"""Reference topology and the two required interleaved BIO batches.

Topology
--------
* role ``A``: SNI ``site-a.internal`` -> site-a Context, ALPN priority
  ``[h2, http/1.1]`` (h2 preferred).
* role ``B``: SNI ``site-b.internal`` -> site-b Context, ALPN priority
  ``[http/1.1, h2]`` (exactly reversed).
* role ``D``: no SNI -> the entry/default Context whose ALPN callback is the
  default site's policy ``[h2, http/1.1]``.

Every client Connection inherits an offer list from its client Context; a
batch may additionally override one connection with
``Connection.set_alpn_protos`` to model a client overriding the inherited
proposal on a single connection instance.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

from OpenSSL import SSL

from .biopump import BioPair, business_exchange, run_interleaved
from .router import (
    ALPN_H2,
    ALPN_HTTP_1_1,
    HandshakeRecord,
    SiteSpec,
    SniAlpnRouter,
)

#: The proposal every client Context inherits.
INHERITED_OFFERS: tuple[bytes, ...] = (ALPN_H2, ALPN_HTTP_1_1)

#: Role id -> (site_id reported by the router, SNI to send or None for default).
BATCH_ROLES: tuple[tuple[str, str, str | None], ...] = (
    ("A", "site-a", "site-a.internal"),
    ("B", "site-b", "site-b.internal"),
    ("D", "default", None),
)

SITE_A_ENTRY = "internal://site-a/orders"
SITE_B_ENTRY = "internal://site-b/billing"
DEFAULT_ENTRY = "internal://default-portal/entry"


def build_reference_router(
    certificate_chain: str | bytes,
    private_key: str | bytes,
) -> SniAlpnRouter:
    """Build the reusable router with the two opposite-priority SNI sites."""
    default_site = SiteSpec(
        site_id="default",
        sni_names=(),
        alpn_priority=(ALPN_H2, ALPN_HTTP_1_1),
        business_entry=DEFAULT_ENTRY,
        certificate_chain=certificate_chain,
        private_key=private_key,
    )
    site_a = SiteSpec(
        site_id="site-a",
        sni_names=("site-a.internal",),
        alpn_priority=(ALPN_H2, ALPN_HTTP_1_1),
        business_entry=SITE_A_ENTRY,
        certificate_chain=certificate_chain,
        private_key=private_key,
    )
    site_b = SiteSpec(
        site_id="site-b",
        sni_names=("site-b.internal",),
        alpn_priority=(ALPN_HTTP_1_1, ALPN_H2),
        business_entry=SITE_B_ENTRY,
        certificate_chain=certificate_chain,
        private_key=private_key,
    )
    return SniAlpnRouter(default_site, [site_a, site_b])


def build_client_context(
    offers: tuple[bytes, ...] = INHERITED_OFFERS,
) -> SSL.Context:
    """A client Context carrying the inherited protocol proposal."""
    context = SSL.Context(SSL.TLS_CLIENT_METHOD)
    context.set_alpn_protos(list(offers))
    return context


@dataclass
class BatchResult:
    name: str
    pairs: list[BioPair]
    records: dict[str, HandshakeRecord]
    responses: dict[str, bytes] = field(default_factory=dict)
    timeline: list[dict] = field(default_factory=list)

    def record(self, role: str) -> HandshakeRecord:
        return self.records[role]


def run_batch(
    router: SniAlpnRouter,
    name: str,
    *,
    override_by_role: Mapping[str, tuple[bytes, ...]] | None = None,
    client_offers: tuple[bytes, ...] = INHERITED_OFFERS,
    roles: tuple[tuple[str, str, str | None], ...] = BATCH_ROLES,
) -> BatchResult:
    """Create the batch's BIO pairs, interleave the handshakes and run probes.

    ``override_by_role`` maps a role short id (``"A"``/``"B"``/``"D"``) to the
    per-connection offer list applied via ``Connection.set_alpn_protos``.
    """
    override_by_role = dict(override_by_role or {})
    client_context = build_client_context(client_offers)

    pairs: list[BioPair] = []
    role_by_pair: list[tuple[str, str, str | None]] = []
    for short, site_id, sni_name in roles:
        label = f"{name}/{short}-{site_id}"
        client_conn = SSL.Connection(client_context)
        client_conn.set_connect_state()
        if sni_name is not None:
            client_conn.set_tlsext_host_name(sni_name.encode("ascii"))
        if short in override_by_role:
            # Connection-instance override; the shared client Context's
            # inherited proposal is untouched for every other connection.
            client_conn.set_alpn_protos(list(override_by_role[short]))

        server_conn = SSL.Connection(router.entry_context)
        server_conn.set_accept_state()
        router.track(server_conn, label)

        pairs.append(
            BioPair(label=label, client=client_conn, server=server_conn)
        )
        role_by_pair.append((short, site_id, sni_name))

    timeline = run_interleaved(pairs, router=router)

    records: dict[str, HandshakeRecord] = {}
    responses: dict[str, bytes] = {}
    for pair, (short, _site_id, _sni) in zip(pairs, role_by_pair):
        request = f"BUSINESS-PROBE batch={name} role={short}".encode("ascii")
        responses[short] = business_exchange(router, pair, request)
        records[short] = router.finish_record(pair.server, pair.client)

    return BatchResult(
        name=name,
        pairs=pairs,
        records=records,
        responses=responses,
        timeline=timeline,
    )


def run_unknown_sni_batch(
    router: SniAlpnRouter, name: str = "extra/unknown-sni"
) -> BatchResult:
    """Single connection presenting an SNI name absent from the registry."""
    roles: tuple[tuple[str, str, str | None], ...] = (
        ("U", "default", "unknown.example"),
    )
    return run_batch(router, name, roles=roles)
