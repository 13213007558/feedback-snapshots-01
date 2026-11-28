"""Local-only ItsDangerous evidence demo for a support "link won't open" case.

Everything here is generated on this machine with throwaway keys. No real
secret, token, or user identifier is read or written.

Real ItsDangerous entry points used (src/itsdangerous):
  - URLSafeTimedSerializer.dumps / loads          (timed.py + url_safe.py)
  - TimestampSigner.unsign(return_timestamp=True) (timed.py)
  - Serializer.loads_unsafe                       (serializer.py)
  - exceptions BadSignature / BadTimeSignature /
    SignatureExpired / BadPayload                 (exc.py)
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from itsdangerous import BadPayload, BadSignature, BadTimeSignature, SignatureExpired, URLSafeTimedSerializer

# Throwaway, locally generated configuration. Not a production secret.
LINK_SALT = "support-reset-link"
MAX_AGE_SECONDS = 3600
# secret_keys are ordered oldest -> newest; the last one signs (serializer.py:203).
signer = URLSafeTimedSerializer(
    secret_key=["local-old-key-000", "local-current-key-999"],
    salt=LINK_SALT,
    signer_kwargs={"digest_method": hashlib.sha256},
)
# Deliberately mismatched verifiers, used only to reproduce config drift.
wrong_key_signer = URLSafeTimedSerializer(
    secret_key="a-different-key-777",
    salt=LINK_SALT,
    signer_kwargs={"digest_method": hashlib.sha256},
)
wrong_salt_signer = URLSafeTimedSerializer(
    secret_key=["local-old-key-000", "local-current-key-999"],
    salt="a-different-salt",
    signer_kwargs={"digest_method": hashlib.sha256},
)
wrong_digest_signer = URLSafeTimedSerializer(
    secret_key=["local-old-key-000", "local-current-key-999"],
    salt=LINK_SALT,
)  # default digest is sha1 (signer.py:54)

# Demo-only business object. This is the ONLY place business fields appear;
# they never reach the ticket (see classify() / build_ticket() below).
DEMO_BUSINESS = {"order_id": "demo-order-1234", "purpose": "reset"}


@dataclass
class Verdict:
    category: str          # the only "what happened" field allowed in a ticket
    time_source: str       # where any displayed time is allowed to come from
    trusted_payload: bool  # whether the app may treat the payload as business data


def classify(token: str, verifier: URLSafeTimedSerializer) -> tuple[Verdict, dict]:
    """Return a ticket-safe verdict plus a local evidence bundle.

    The evidence bundle is for the local/debug log only. The ticket keeps
    category + time_source + an anonymous marker, never token/payload/key.
    """
    evidence: dict = {"exception": None, "date_signed": None, "payload_seen": None}

    # Order matters: SignatureExpired IS a BadTimeSignature IS a BadSignature.
    try:
        # EP3: a value is returned (and load_payload runs) only after HMAC + age pass.
        payload, ts = verifier.loads(token, max_age=MAX_AGE_SECONDS, return_timestamp=True)
        evidence["payload_seen"] = payload
        evidence["date_signed"] = ts.isoformat()
        return (
            Verdict("valid", "embedded_ts_after_hmac_ok", True),
            evidence,
        )
    except SignatureExpired as exc:
        # EP1/EP2a: HMAC already verified, so date_signed here is authentic.
        # exc.payload is the signed value but it is past max_age: do not authorize.
        evidence["exception"] = "SignatureExpired"
        evidence["date_signed"] = exc.date_signed.isoformat() if exc.date_signed else None
        return (
            Verdict("expired", "embedded_ts_after_hmac_ok", False),
            evidence,
        )
    except BadTimeSignature as exc:
        # EP2b: HMAC FAILED. date_signed (if present) was parsed out of the
        # unauthenticated bytes (timed.py:119-130) and is attacker-controllable.
        evidence["exception"] = "BadTimeSignature"
        evidence["date_signed"] = exc.date_signed.isoformat() if exc.date_signed else None
        return (
            Verdict("signature_invalid", "no_trusted_time", False),
            evidence,
        )
    except BadPayload as exc:
        # Signature was fine but the body could not be deserialized (serializer.py:264).
        evidence["exception"] = "BadPayload"
        return (
            Verdict("undecodable_body", "no_trusted_time", False),
            evidence,
        )
    except BadSignature as exc:
        # No usable separator / no parseable signed value (signer.py:248).
        evidence["exception"] = "BadSignature"
        evidence["payload_seen"] = exc.payload
        return (
            Verdict("malformed", "no_trusted_time", False),
            evidence,
        )


def anonymous_marker(token: str) -> str:
    """One-way correlation marker. A separate correlation key (not the signing
    key) keyed-hashes the token; the raw token is never stored in the ticket."""
    correlation_key = b"local-correlation-key-not-the-signing-key"
    digest = hmac.new(correlation_key, token.encode(), hashlib.sha256).hexdigest()
    return f"anon_{digest[:16]}"


def build_ticket(token: str, verdict: Verdict) -> dict:
    """Minimum allowed ticket record: category + time source + anon marker."""
    return {
        "category": verdict.category,
        "time_source": verdict.time_source,
        "correlation": anonymous_marker(token),
        # Deliberately absent: raw token, signature, order_id, any user id, key.
    }


def show(title: str, token: str, verifier: URLSafeTimedSerializer) -> None:
    print("=" * 78)
    print(title)
    print(f"  token(debug only, truncated): {token[:48]}...  len={len(token)}")
    verdict, evidence = classify(token, verifier)
    print(f"  evidence : {evidence}")
    print(f"  verdict  : {verdict}")
    print(f"  ticket   : {build_ticket(token, verdict)}")


def main() -> None:
    # 0) Baseline normal sample, freshly signed on this machine.
    good = signer.dumps(DEMO_BUSINESS)
    show("1. normal signed sample -> verifier with matching config", good, signer)

    # 1) Real expiry: sign a token whose embedded timestamp is already old.
    # Force an old embedded timestamp by patching the timestamp source locally.
    expired_serializer = URLSafeTimedSerializer(
        secret_key=["local-old-key-000", "local-current-key-999"],
        salt=LINK_SALT,
        signer_kwargs={"digest_method": hashlib.sha256},
    )
    old_timestamp_signer = expired_serializer.make_signer()
    old_timestamp_signer.get_timestamp = lambda: 1_500_000_000  # fixed old epoch
    expired_token = old_timestamp_signer.sign(
        expired_serializer.dump_payload(DEMO_BUSINESS)
    ).decode()
    show("2. authentic but expired (HMAC ok, age > max_age)", expired_token, signer)

    # 2-4) Deliberately mismatched configuration against the good token.
    show("3. wrong secret key (config drift, not proof of forgery)", good, wrong_key_signer)
    show("4. wrong salt (salt participates in key derivation, signer.py:202)", good, wrong_salt_signer)
    show("5. wrong digest sha256->sha1 (HMAC mismatch)", good, wrong_digest_signer)

    # 5) Tampering: flip one character of the signature segment.
    tampered = good[:-2] + ("AA" if good[-2:] != "AA" else "BB")
    show("6. tampered token (body/signature altered)", tampered, signer)

    # 6) Malformed: no separator at all.
    show("7. malformed token (no separator)", "not-a-signed-value", signer)

    # 7) The anti-pattern: treating an exception's payload as trusted business data.
    print("=" * 78)
    print("8. ANTI-PATTERN: trusting exception payload / loads_unsafe on a bad token")
    attacker_token = wrong_key_signer.dumps({"order_id": "ATTACKER-CHOSEN", "purpose": "reset"})
    # The real support verifier cannot validate it:
    verdict, _ = classify(attacker_token, signer)
    print(f"   correct verdict : {verdict.category} (no business data used)")
    # What naive code can still read without a valid signature:
    valid_flag, unsafe_payload = signer.loads_unsafe(attacker_token, max_age=MAX_AGE_SECONDS)
    print(f"   loads_unsafe    : signature_valid={valid_flag}, payload={unsafe_payload}")
    try:
        signer.loads(attacker_token, max_age=MAX_AGE_SECONDS)
    except BadTimeSignature as exc:
        print(
            "   BadTimeSignature.date_signed on a FAILED hmac =",
            exc.date_signed,
            "(parsed from unauthenticated bytes; do NOT display as issue time)",
        )
    print("   Wrong conclusion if you trust the payload: 'order ATTACKER-CHOSEN had a")
    print("   valid link' -- but the HMAC never matched, so no issuance is proven.")


if __name__ == "__main__":
    main()
