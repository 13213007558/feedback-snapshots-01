"""Reusable SNI-routed pyOpenSSL wiring with per-site ALPN priority.

The public entry ``Context`` owns the SNI dispatch callback and the default
site's ALPN selection.  Each SNI site owns its own ``Context`` with its own
ALPN priority callback.  Because OpenSSL processes the SNI callback before the
ALPN callback and reads the ALPN callback from the connection's *current*
``SSL_CTX``, switching the connection with ``Connection.set_context`` inside
the SNI callback makes the ALPN choice come from the site finally selected by
SNI.  The entry Context's default ALPN callback only runs for connections that
never switched (no SNI or an unknown name).

See ``router.py`` for the wiring and ``verify_sni_alpn.py`` for the
memory-BIO interleaved proof.
"""

from .biopump import (
    BioPair,
    business_exchange,
    parse_marker_document,
    pump_pair,
    run_interleaved,
)
from .materials import SAN_NAMES, ensure_shared_material
from .router import (
    ALPN_H2,
    ALPN_HTTP_1_1,
    HandshakeRecord,
    SiteSpec,
    SniAlpnRouter,
    decode_protocol,
    select_alpn_by_priority,
)
from .scenario import (
    BATCH_ROLES,
    INHERITED_OFFERS,
    build_reference_router,
    run_batch,
    run_unknown_sni_batch,
)

__all__ = [
    "ALPN_HTTP_1_1",
    "ALPN_H2",
    "BATCH_ROLES",
    "BioPair",
    "HandshakeRecord",
    "INHERITED_OFFERS",
    "SAN_NAMES",
    "SiteSpec",
    "SniAlpnRouter",
    "build_reference_router",
    "business_exchange",
    "decode_protocol",
    "ensure_shared_material",
    "parse_marker_document",
    "pump_pair",
    "run_batch",
    "run_interleaved",
    "run_unknown_sni_batch",
    "select_alpn_by_priority",
]
