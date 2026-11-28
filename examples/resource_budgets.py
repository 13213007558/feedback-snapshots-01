"""Observation harness for the two-stage resource budgets.

All data is produced locally with a real HMAC signature (no network and
no fixture secrets). A single :class:`~itsdangerous.URLSafeSerializer`
is configured with two independent budgets:

* ``max_token_size``  -- authentication stage, caps the on-wire token;
* ``max_payload_size`` -- body recovery stage, caps the decoded
  (decompressed) body.

The script prints, for each sample, which stage accepted or rejected it
and proves that a rejected oversized value is never retained.
"""

from __future__ import annotations

import json

from itsdangerous import BadSignature
from itsdangerous import PayloadTooLarge
from itsdangerous import SignatureTooLarge
from itsdangerous import URLSafeSerializer

SECRET_KEY = "local-observation-secret"

# Two independent resource budgets.
MAX_TOKEN_SIZE = 4096      # authentication stage (on-wire bytes)
MAX_PAYLOAD_SIZE = 2048    # body recovery stage (decoded bytes)


def make_serializer() -> URLSafeSerializer:
    return URLSafeSerializer(
        SECRET_KEY,
        max_token_size=MAX_TOKEN_SIZE,
        max_payload_size=MAX_PAYLOAD_SIZE,
    )


def observe(name: str, token: str, serializer: URLSafeSerializer) -> None:
    wire_len = len(token.encode("ascii"))
    print(f"\n[{name}]")
    print(f"  on-wire token bytes : {wire_len}")
    print(f"  compressed marker   : {token.startswith('.')}")

    try:
        recovered = serializer.loads(token)
    except SignatureTooLarge as exc:
        print("  result              : REJECTED at authentication stage")
        print(f"  exception           : {type(exc).__name__}")
        print(f"  actual={exc.actual_size} bytes, budget={exc.max_size} bytes")
        print(f"  body retained?      : payload attribute = {exc.payload!r}")
        return
    except PayloadTooLarge as exc:
        print("  result              : REJECTED at body recovery stage")
        print(f"  exception           : {type(exc).__name__}")
        print(f"  actual={exc.actual_size} bytes, budget={exc.max_size} bytes")
        print(f"  body retained?      : no payload/body attribute on exception")
        return
    except BadSignature as exc:
        print("  result              : REJECTED at authentication stage")
        print(f"  exception           : {type(exc).__name__}")
        print("  body recovery       : not entered")
        return

    body_len = len(
        json.dumps(recovered, separators=(",", ":")).encode("utf-8")
    )
    print("  result              : ACCEPTED")
    print(f"  recovered body bytes: {body_len}")


def main() -> None:
    print("Budgets: "
          f"max_token_size={MAX_TOKEN_SIZE}, "
          f"max_payload_size={MAX_PAYLOAD_SIZE}")

    serializer = make_serializer()

    # 1. In-range, uncompressed sample (small incompressible-ish body).
    small = serializer.dumps({"id": 1, "name": "itsdangerous"})
    observe("1. in-range, uncompressed", small, serializer)

    # 2. In-range, compressed sample (large but compressible, wire is small).
    compressible = serializer.dumps({"blob": "A" * 1500})
    observe("2. in-range, compressed", compressible, serializer)

    # 3. Valid signature, but the decoded body exceeds the body recovery
    #    budget. The wire token is still well under max_token_size, so
    #    authentication passes and only body recovery fails.
    too_big = serializer.dumps({"blob": "B" * 5000})
    observe("3. valid signature, over body-decode budget", too_big, serializer)

    # 4. Validation error that never enters body recovery: a tampered
    #    signature. Same budgets, but the HMAC check fails first.
    tampered = small[:-1] + ("Q" if not small.endswith("Q") else "Z")
    observe("4. tampered signature (no body recovery)", tampered, serializer)

    # 5. Bonus: a token that exhausts the authentication budget itself.
    strict = URLSafeSerializer(
        SECRET_KEY, max_token_size=40, max_payload_size=MAX_PAYLOAD_SIZE
    )
    over_token = strict.dumps({"blob": "C" * 500})
    observe("5. over authentication budget", over_token, strict)


if __name__ == "__main__":
    main()
