"""Resume validation guard shared by the export worker and the verifier."""
from __future__ import annotations

from sqlalchemy import create_engine

from .config import LabConfig
from .schema import db_identity
from .tokens import (
    REASON_UNKNOWN_VIEW,
    Continuation,
    TokenError,
    decode_token,
)
from .views import fetch_anchor_binding


def validate_resume_token(
    cfg: LabConfig, target_generation: str, token_text: str
) -> tuple[Continuation, object]:
    """Verify a resume token against the concrete target database.

    Returns ``(continuation, engine)``; the caller owns engine disposal.
    Raises :class:`TokenError` with a precise reason before any export query.
    """
    engine = create_engine(cfg.url(target_generation), future=True)
    try:
        system_identifier, _db_oid = db_identity(engine)
        cont = decode_token(
            token_text,
            cfg.token_secret,
            expected_generation=target_generation,
            expected_system_identifier=system_identifier,
        )
        anchor = fetch_anchor_binding(cfg, target_generation, cont.binding.view_id)
        if anchor is None:
            raise TokenError(
                REASON_UNKNOWN_VIEW,
                f"view {cont.binding.view_id!r} has no anchor in the {target_generation} "
                "database; the continuation position was issued by a different "
                "experiment or database generation",
                detail={"view_id": cont.binding.view_id, "target_generation": target_generation},
            )
        if anchor.system_identifier != cont.binding.system_identifier:
            raise TokenError(
                "VIEW_BINDING_MISMATCH",
                "anchor cluster identity does not match the token binding",
            )
        return cont, engine
    except Exception:
        engine.dispose()
        raise
