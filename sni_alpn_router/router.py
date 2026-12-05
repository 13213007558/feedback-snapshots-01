"""Core reusable wiring: one TLS entry, SNI-selected Contexts, per-site ALPN.

Wiring contract
---------------
* ``SniAlpnRouter.entry_context`` is the single public Context the proxy binds
  its listening socket to (it is the Context passed to every accepted server
  ``Connection``).  It is configured with the default site's certificate
  material and carries the *default* ALPN select callback plus the SNI
  servername callback.
* Every SNI site is a :class:`SiteSpec` with its own priority order and its own
  ``Context``.  That Context carries the site's ALPN select callback, which
  chooses by the site's priority among the protocols the client actually
  offered on this connection.
* The SNI callback looks the name up and, on a match, calls
  ``Connection.set_context(site_context)``.  OpenSSL runs the SNI callback
  while parsing the ClientHello and only afterwards runs the ALPN select
  callback using the connection's current ``SSL_CTX`` -- the site Context we
  just installed.  Therefore the real ALPN choice for the connection is made
  by the SNI-final site Context.
* A connection with no SNI (or an unrecognised name) keeps the entry Context,
  so the entry Context's ALPN callback -- the default site's policy -- is the
  only one that runs for it.

The router is transport agnostic: the same object works with real sockets and
with the in-memory BIO pairs used by the verification script.  Every callback
result is recorded on a :class:`HandshakeRecord` so the four facts required for
diagnosis -- actual offers, SNI, final Context, selected protocol -- plus the
real business entry are observable per connection.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from itertools import count
from typing import Any, Sequence

from OpenSSL import SSL

#: The two application protocols shared by both internal sites.
ALPN_H2 = b"h2"
ALPN_HTTP_1_1 = b"http/1.1"

PathLike = "str | bytes | os.PathLike[str] | os.PathLike[bytes]"


def decode_protocol(proto: bytes | None) -> str | None:
    """Render a wire protocol name for reports."""
    if proto is None:
        return None
    return proto.decode("ascii", errors="replace")


def select_alpn_by_priority(
    offered: Sequence[bytes], priority: Sequence[bytes]
) -> bytes:
    """Pick the server-side ALPN choice.

    The *site's* priority list wins; the client's offer ordering does not.
    The first priority entry that is present in the connection's actual offer
    list is returned.  If nothing overlaps, pyOpenSSL's
    :data:`OpenSSL.SSL.NO_OVERLAPPING_PROTOCOLS` sentinel is returned so
    OpenSSL acknowledges no ALPN extension instead of aborting the handshake.
    """
    offered_set = list(offered)
    for protocol in priority:
        if protocol in offered_set:
            return protocol
    return SSL.NO_OVERLAPPING_PROTOCOLS


@dataclass(frozen=True)
class SiteSpec:
    """One internal site reachable through the shared TLS entry.

    :param site_id: Stable identifier used in records and business markers.
    :param sni_names: DNS names that route to this site (ASCII).  The default
        site passes an empty tuple because it is the entry-Context fallback.
    :param alpn_priority: This site's server-side ALPN preference, most
        preferred first.  The two SNI sites use the same protocol set in
        exactly opposite orders.
    :param business_entry: Opaque but stable identity of the real business
        entry/backend the proxy forwards to after the handshake.  The memory
        BIO verification echoes it back in the application marker.
    :param certificate_chain: PEM certificate/chain file shared by this Context.
        Both SNI sites may point at the same local material.
    :param private_key: PEM private key file matching ``certificate_chain``.
    """

    site_id: str
    sni_names: tuple[str, ...]
    alpn_priority: tuple[bytes, ...]
    business_entry: str
    certificate_chain: Any = None
    private_key: Any = None


@dataclass
class HandshakeRecord:
    """Everything observable for one proxied TLS connection."""

    label: str
    conn_id: int = 0
    #: SNI as decoded from the ClientHello; ``None`` when no SNI extension.
    sni: str | None = None
    #: ``sni`` | ``default-no-sni`` | ``unknown-sni``.
    routing: str | None = None
    #: Protocols the server ALPN callback actually received for this connection
    #: (this reflects per-connection ``Connection.set_alpn_protos`` overrides).
    offered: list[bytes] = field(default_factory=list)
    #: ``site_id`` of the Context whose ALPN callback made the choice.
    alpn_callback_owner: str | None = None
    #: Value returned by that callback (the server's selection decision).
    callback_selection: bytes | None = None
    #: ``site_id`` of the Context the connection ends up bound to.
    final_site_id: str | None = None
    #: The final pyOpenSSL Context object (identity comparisons only).
    final_context: SSL.Context | None = None
    final_context_label: str | None = None
    #: ``SSL_get0_alpn_selected`` on the server Connection after handshake.
    server_negotiated: bytes | None = None
    #: The same value read on the client Connection (peer's view).
    client_negotiated: bytes | None = None
    tls_version: str | None = None
    #: Application-layer probe exchanged over the established TLS channel.
    business_request: bytes | None = None
    business_reply: bytes | None = None
    business_entry_marker: str | None = None
    business_alpn: bytes | None = None
    events: list[str] = field(default_factory=list)
    error: str | None = None

    def offered_text(self) -> list[str]:
        return [decode_protocol(p) or "?" for p in self.offered]

    def negotiated_text(self) -> str:
        return decode_protocol(self.server_negotiated) or "-"


class SniAlpnRouter:
    """Build and own the entry Context and all SNI site Contexts."""

    def __init__(
        self,
        default_site: SiteSpec,
        sites: Sequence[SiteSpec],
    ) -> None:
        self.default_site = default_site
        self.sites: tuple[SiteSpec, ...] = tuple(sites)
        self._site_by_id: dict[str, SiteSpec] = {
            default_site.site_id: default_site
        }
        for site in self.sites:
            if site.site_id in self._site_by_id:
                raise ValueError(f"duplicate site_id: {site.site_id!r}")
            self._site_by_id[site.site_id] = site
            if set(site.sni_names) & set(default_site.sni_names):
                raise ValueError("default site must not claim SNI names")

        self._sni_index: dict[bytes, SiteSpec] = {}
        for site in self.sites:
            for name in site.sni_names:
                key = (
                    name.encode("ascii")
                    if isinstance(name, str)
                    else bytes(name)
                )
                if key in self._sni_index:
                    raise ValueError(f"duplicate SNI name: {name!r}")
                self._sni_index[key] = site

        #: Completed records, in handshake completion order.
        self.records: list[HandshakeRecord] = []
        #: Global ordered callback trace with round tags from the BIO driver.
        self.event_log: list[str] = []
        #: Set by the interleaved BIO driver so log lines show advancement round.
        self.current_round: int | None = None

        self._seq = count(1)
        self._active: dict[SSL.Connection, HandshakeRecord] = {}
        self._context_site: dict[SSL.Context, str] = {}
        self._site_contexts: dict[str, SSL.Context] = {}

        # The public entry Context: default cert/config + default ALPN policy +
        # the single SNI dispatch callback.  All configuration happens before
        # any Connection is created from it (pyOpenSSL marks Contexts used).
        self.entry_context = self._build_context(
            default_site, owner=default_site.site_id
        )
        self._context_site[self.entry_context] = default_site.site_id

        for site in self.sites:
            context = self._build_context(site, owner=site.site_id)
            self._site_contexts[site.site_id] = context
            self._context_site[context] = site.site_id

        self.entry_context.set_tlsext_servername_callback(self._on_servername)

    # -- construction -------------------------------------------------------

    def _log(self, message: str) -> None:
        round_tag = (
            f"r{self.current_round}] "
            if self.current_round is not None
            else ""
        )
        self.event_log.append(f"#{next(self._seq):03d} [{round_tag}{message}")

    def _build_context(self, site: SiteSpec, *, owner: str) -> SSL.Context:
        context = SSL.Context(SSL.TLS_SERVER_METHOD)
        if site.certificate_chain is not None:
            context.use_certificate_chain_file(
                os.fspath(site.certificate_chain)
            )
        if site.private_key is not None:
            context.use_privatekey_file(os.fspath(site.private_key))
        context.set_alpn_select_callback(self._make_alpn_callback(site, owner))
        return context

    def _make_alpn_callback(self, site: SiteSpec, owner: str):
        priority = tuple(site.alpn_priority)

        def select_alpn(conn: SSL.Connection, offered: list[bytes]) -> bytes:
            record = self._active.get(conn)
            if record is None:  # defensive: track() is normally called first
                record = self.track(conn, label=f"unlabeled-0x{id(conn):x}")
            record.offered = list(offered)
            record.alpn_callback_owner = owner

            chosen = select_alpn_by_priority(offered, priority)
            offered_text = [decode_protocol(p) or "?" for p in offered]
            priority_text = [decode_protocol(p) or "?" for p in priority]
            if chosen is SSL.NO_OVERLAPPING_PROTOCOLS:
                record.callback_selection = b""
                message = (
                    f"ALPN callback owner={owner} NO-OVERLAP "
                    f"offered={offered_text} priority={priority_text}"
                )
                record.events.append(message)
                self._log(message)
                return SSL.NO_OVERLAPPING_PROTOCOLS

            record.callback_selection = chosen
            message = (
                f"ALPN callback owner={owner} offered={offered_text} "
                f"priority={priority_text} -> {decode_protocol(chosen)}"
            )
            record.events.append(message)
            self._log(message)
            return chosen

        return select_alpn

    # -- SNI dispatch -------------------------------------------------------

    def _on_servername(self, conn: SSL.Connection) -> None:
        raw_name = conn.get_servername()
        name = (
            raw_name.decode("ascii", errors="replace")
            if raw_name is not None
            else None
        )
        record = self._active.get(conn)
        if record is None:
            record = self.track(conn, label=f"unlabeled-0x{id(conn):x}")
        record.sni = name

        site = self._sni_index.get(raw_name) if raw_name is not None else None
        if site is not None:
            site_context = self._site_contexts[site.site_id]
            # This is the decisive wiring call: after it returns, OpenSSL's
            # ALPN selection uses site_context's callback/priority.
            conn.set_context(site_context)
            record.routing = "sni"
            record.final_site_id = site.site_id
            record.final_context = site_context
            record.final_context_label = self.context_label(site_context)
            message = (
                f"SNI={name!r} matched site={site.site_id} -> "
                f"conn.set_context({self.context_label(site_context)})"
            )
        else:
            record.routing = (
                "default-no-sni" if raw_name is None else "unknown-sni"
            )
            record.final_site_id = self.default_site.site_id
            record.final_context = self.entry_context
            record.final_context_label = self.context_label(self.entry_context)
            message = (
                f"SNI={name!r} unmatched ({record.routing}) -> keep entry "
                f"Context {self.context_label(self.entry_context)}; "
                f"default site={self.default_site.site_id}"
            )
        record.events.append(message)
        self._log(message)

    # -- per-connection bookkeeping ----------------------------------------

    def track(self, conn: SSL.Connection, label: str) -> HandshakeRecord:
        """Register a server Connection before/during its handshake."""
        record = HandshakeRecord(label=label, conn_id=id(conn))
        self._active[conn] = record
        self._log(f"track server connection label={label} conn=0x{id(conn):x}")
        return record

    def finish_record(
        self,
        server_conn: SSL.Connection,
        client_conn: SSL.Connection | None = None,
    ) -> HandshakeRecord:
        """Fill in the wire-negotiated facts and archive the record."""
        record = self._active.pop(server_conn, None)
        if record is None:
            raise KeyError(
                f"no active record tracked for connection {server_conn!r}"
            )
        try:
            server_selected = server_conn.get_alpn_proto_negotiated()
            record.server_negotiated = server_selected or None
            if client_conn is not None:
                client_selected = client_conn.get_alpn_proto_negotiated()
                record.client_negotiated = client_selected or None
            record.tls_version = server_conn.get_protocol_version_name()
            final_context = server_conn.get_context()
            record.final_context = final_context
            record.final_context_label = self.context_label(final_context)
            owner = self._context_site.get(final_context)
            if owner is not None:
                record.final_site_id = owner
        except Exception as exc:  # - keep the run reportable
            record.error = f"{type(exc).__name__}: {exc}"
        self.records.append(record)
        self._log(
            f"finish label={record.label} "
            f"server_alpn={decode_protocol(record.server_negotiated)} "
            f"client_alpn={decode_protocol(record.client_negotiated)} "
            f"final_site={record.final_site_id}"
        )
        return record

    # -- business entry -----------------------------------------------------

    def site_for_id(self, site_id: str | None) -> SiteSpec:
        if site_id is None:
            return self.default_site
        return self._site_by_id[site_id]

    def context_for_site(self, site_id: str) -> SSL.Context:
        if site_id == self.default_site.site_id:
            return self.entry_context
        return self._site_contexts[site_id]

    def context_label(self, context: SSL.Context) -> str:
        owner = self._context_site.get(context, "unmanaged")
        return f"Context(owner={owner}, pyid=0x{id(context):x})"

    def render_business_reply(
        self, server_conn: SSL.Connection, request: bytes
    ) -> bytes:
        """Build the real business marker for the site the conn finally routes to.

        The ALPN field is read from the live Connection's negotiated value;
        the marker therefore reports the true negotiation result rather than
        any Context-configured preference.
        """
        record = self._active.get(server_conn)
        site = self.site_for_id(record.final_site_id if record else None)
        negotiated = server_conn.get_alpn_proto_negotiated()
        tls_version = server_conn.get_protocol_version_name()
        if record is not None:
            record.business_request = request
            record.business_alpn = negotiated or None
            record.business_entry_marker = site.business_entry

        echo = request.decode("utf-8", errors="replace").strip()
        lines = [
            "BUSINESS-OK",
            f"BUSINESS-ENTRY: {site.business_entry}",
            f"SITE-ID: {site.site_id}",
            f"ALPN-NEGOTIATED: {decode_protocol(negotiated) or '-'}",
            f"TLS-VERSION: {tls_version}",
            f"REQUEST-ECHO: {echo}",
            "",
        ]
        reply = "\n".join(lines).encode("utf-8")
        if record is not None:
            record.business_reply = reply
        return reply
