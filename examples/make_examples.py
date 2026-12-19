"""Writes the example configs and tokens used in the README and CI.

Everything here is synthetic: secrets are random or obvious placeholders, the
RSA modulus values are random bytes (not real keys) and the card number is a
public test number.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from pathlib import Path

HERE = Path(__file__).parent
NOW = 1_766_100_000  # fixed timestamp so the output is stable


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_token(header: dict, payload: dict, key: bytes | None) -> str:
    h = b64(json.dumps(header, separators=(",", ":")).encode())
    p = b64(json.dumps(payload, separators=(",", ":")).encode())
    if key is None:
        return f"{h}.{p}."
    sig = hmac.new(key, f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{b64(sig)}"


def main() -> None:
    weak = {
        "service": "orders-api (example)",
        "algorithms": ["HS256", "RS256", "none"],
        "secret": "changeme",
        "issuer": "https://auth.example.test",
        "audience": "",
        "access_token_ttl_seconds": 86400,
        "refresh_token_ttl_seconds": 90 * 86400,
        "leeway_seconds": 600,
        "verify": {"signature": True, "exp": False, "aud": False},
        "jwks": {"keys": [
            {"kty": "RSA", "alg": "RS256", "n": b64(secrets.token_bytes(128)), "e": "AQAB",
             "created": "2025-01-10"},
        ]},
    }
    good = {
        "service": "billing-api (example)",
        "algorithms": ["RS256"],
        "issuer": "https://auth.example.test",
        "audience": "billing-api",
        "access_token_ttl_seconds": 900,
        "refresh_token_ttl_seconds": 14 * 86400,
        "leeway_seconds": 30,
        "verify": {"signature": True, "exp": True, "aud": True, "iss": True},
        "jwks": {"keys": [
            {"kty": "RSA", "alg": "RS256", "kid": "2026-11", "n": b64(secrets.token_bytes(256)),
             "e": "AQAB", "created": "2026-11-01"},
        ]},
    }
    key = b"changeme"
    base = {"iss": "https://auth.example.test", "aud": "orders-api", "iat": NOW}
    tokens = [
        "# synthetic tokens for jwtlint examples",
        make_token({"alg": "HS256", "typ": "JWT"}, {**base, "sub": "u-1001", "exp": NOW + 900}, key),
        make_token({"alg": "none", "typ": "JWT"}, {**base, "sub": "u-1002", "exp": NOW + 900}, None),
        make_token({"alg": "HS256", "typ": "JWT"}, {"sub": "u-1003", "iat": NOW}, key),
        make_token({"alg": "HS256", "typ": "JWT", "jku": "https://attacker.example/keys.json"},
                   {**base, "sub": "u-1004", "exp": NOW + 900}, key),
        make_token({"alg": "HS256", "typ": "JWT"},
                   {**base, "sub": "u-1005", "exp": NOW + 30 * 86400,
                    "profile": {"password": "hunter2", "note": "card 4111 1111 1111 1111"}}, key),
        "not-a-token",
    ]
    (HERE / "weak.json").write_text(json.dumps(weak, indent=2) + "\n")
    (HERE / "good.json").write_text(json.dumps(good, indent=2) + "\n")
    (HERE / "tokens.txt").write_text("\n".join(tokens) + "\n")
    print("wrote weak.json, good.json, tokens.txt")


if __name__ == "__main__":
    main()
