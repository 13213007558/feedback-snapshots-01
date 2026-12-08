"""Explicit invalid-continuation matrix + cross-DB key collision demo."""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, text

from .config import LabConfig
from .guards import validate_resume_token
from .schema import db_identity
from .tokens import (
    REASON_BAD_SIGNATURE,
    REASON_BINDING_MISMATCH,
    REASON_MALFORMED,
    REASON_UNKNOWN_VIEW,
    Continuation,
    TokenError,
    ViewBinding,
    encode_token,
)
from .views import ViewKeeper


def _expect_reason(fn, expected: str) -> dict[str, Any]:
    try:
        fn()
    except TokenError as exc:
        return {"expected": expected, "actual": exc.reason, "pass": exc.reason == expected, "message": exc.message}
    except Exception as exc:  # noqa: BLE001
        return {"expected": expected, "actual": f"UNEXPECTED:{type(exc).__name__}", "pass": False, "message": str(exc)}
    return {"expected": expected, "actual": "ACCEPTED", "pass": False, "message": "invalid token was accepted"}


def run_negative_suite(cfg: LabConfig, collision_token_path: str | None = None, log=print) -> dict[str, Any]:
    """Create two ephemeral pinned views (one per cluster) and attack tokens."""
    cfg.ensure_dirs()
    keeper_old = ViewKeeper(cfg, "old", view_id="NEG_OLD")
    keeper_new = ViewKeeper(cfg, "new", view_id="NEG_NEW")
    results: list[dict[str, Any]] = []
    collision: dict[str, Any] = {}
    try:
        old_binding = keeper_old.create()
        new_binding = keeper_new.create()
        secret = cfg.token_secret

        old_cont = Continuation(
            binding=old_binding,
            last_sort_key=0,
            last_id=1,
            rows_delivered=1,
            batch_no=1,
            stream_id="st_neg_old",
            issued_at=time.time(),
        )
        old_token = encode_token(old_cont, secret)
        new_cont = Continuation(
            binding=new_binding,
            last_sort_key=0,
            last_id=1,
            rows_delivered=1,
            batch_no=1,
            stream_id="st_neg_new",
            issued_at=time.time(),
        )
        new_token = encode_token(new_cont, secret)

        # 1. Old-generation token presented to the NEW reader -> binding mismatch.
        results.append({
            "case": "old_token_to_new_reader",
            **_expect_reason(
                lambda: validate_resume_token(cfg, "new", old_token),
                REASON_BINDING_MISMATCH,
            ),
        })
        # 2. New-generation token presented to the OLD reader.
        results.append({
            "case": "new_token_to_old_reader",
            **_expect_reason(
                lambda: validate_resume_token(cfg, "old", new_token),
                REASON_BINDING_MISMATCH,
            ),
        })
        # 3. Tampered signature.
        tampered = old_token[:-4] + ("AAAA" if not old_token.endswith("AAAA") else "BBBB")
        results.append({
            "case": "tampered_signature",
            **_expect_reason(
                lambda: validate_resume_token(cfg, "old", tampered),
                REASON_BAD_SIGNATURE,
            ),
        })
        # 4. Garbage / non-token string.
        results.append({
            "case": "garbage_token",
            **_expect_reason(
                lambda: validate_resume_token(cfg, "old", "not-a-continuation-position"),
                REASON_MALFORMED,
            ),
        })
        # 5. Correctly signed token for a view that has no anchor in the target DB.
        ghost_binding = ViewBinding(
            view_id="GHOST_VIEW_404",
            generation="old",
            system_identifier=old_binding.system_identifier,
            db_oid=old_binding.db_oid,
            snapshot_id=old_binding.snapshot_id,
            fingerprint={},
        )
        ghost_token = encode_token(
            Continuation(
                binding=ghost_binding, last_sort_key=0, last_id=1,
                rows_delivered=1, batch_no=1, stream_id="st_ghost", issued_at=time.time(),
            ),
            secret,
        )
        results.append({
            "case": "unknown_view",
            **_expect_reason(
                lambda: validate_resume_token(cfg, "old", ghost_token),
                REASON_UNKNOWN_VIEW,
            ),
        })
        # 6. Positive control: the genuine old token validates against OLD.
        try:
            cont, engine = validate_resume_token(cfg, "old", old_token)
            engine.dispose()
            positive_ok = cont.binding.view_id == "NEG_OLD"
            results.append({
                "case": "valid_old_token_positive_control",
                "expected": "ACCEPT", "actual": "ACCEPTED" if positive_ok else "WRONG_VIEW",
                "pass": positive_ok, "message": "genuine token accepted by its own view",
            })
        except TokenError as exc:
            results.append({
                "case": "valid_old_token_positive_control",
                "expected": "ACCEPT", "actual": exc.reason, "pass": False, "message": exc.message,
            })

        # 7. Real cross-DB pagination collision demo using a scenario token.
        if collision_token_path and Path(collision_token_path).is_file():
            token_text = Path(collision_token_path).read_text(encoding="utf-8").strip()
            try:
                from .tokens import decode_token

                old_engine = create_engine(cfg.url("old"), future=True)
                old_sysid, _ = db_identity(old_engine)
                old_cont_real = decode_token(
                    token_text, secret, expected_generation="old",
                    expected_system_identifier=old_sysid,
                )
                boundary = old_cont_real.boundary()
                old_engine.dispose()
                if boundary is not None:
                    new_engine = create_engine(cfg.url("new"), future=True)
                    with new_engine.connect() as conn:
                        rows = conn.execute(
                            text(
                                "select id, sort_key from export_items "
                                "where (sort_key, id) > (:sk, :id) "
                                "order by sort_key asc, id asc limit 5"
                            ),
                            {"sk": boundary[0], "id": boundary[1]},
                        ).all()
                        new_fp = conn.execute(
                            text(
                                "select count(*), coalesce(sum(hashtextextended("
                                "sort_key::text || '#' || id::text, 0)),0) from export_items"
                            )
                        ).one()
                    new_engine.dispose()
                    collision = {
                        "boundary": list(boundary),
                        "same_tuple_queried_on_new": True,
                        "new_rows_after_boundary": [[r[1], r[0]] for r in rows],
                        "new_count": int(new_fp[0]),
                        "new_hash_sum": int(new_fp[1]),
                        "old_view_fingerprint": old_cont_real.binding.fingerprint,
                        "guard_rejects_old_token_on_new": False,
                    }
                    try:
                        validate_resume_token(cfg, "new", token_text)
                    except TokenError as exc:
                        collision["guard_rejects_old_token_on_new"] = exc.reason == REASON_BINDING_MISMATCH
                        collision["guard_reason"] = exc.reason
            except Exception as exc:  # noqa: BLE001
                collision = {"error": f"{type(exc).__name__}: {exc}"}
    finally:
        keeper_old.close()
        keeper_new.close()

    all_pass = all(item["pass"] for item in results)
    report = {"ok": all_pass, "cases": results, "collision_demo": collision, "ts": time.time()}
    out = cfg.runtime_dir / "negative_report.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    log(f"[negative] matrix all_pass={all_pass} cases={len(results)}")
    for item in results:
        log(f"[negative] {'PASS' if item['pass'] else 'FAIL'} {item['case']}: {item['actual']}")
    if collision:
        log(f"[negative] collision demo: {json.dumps(collision, ensure_ascii=False)[:600]}")
    return report
