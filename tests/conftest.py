import base64
import json

import pytest


def _b64(obj) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


@pytest.fixture
def make_token():
    def _make(header, payload, sig="c2ln"):
        return f"{_b64(header)}.{_b64(payload)}.{sig}"
    return _make


@pytest.fixture
def good_cfg():
    return {
        "algorithms": ["RS256"],
        "issuer": "https://auth.example.test",
        "audience": "api",
        "access_token_ttl_seconds": 900,
        "leeway_seconds": 30,
        "verify": {"signature": True, "exp": True, "aud": True},
        "jwks": {"keys": [{"kty": "RSA", "kid": "k1", "n": base64.urlsafe_b64encode(b"\x01" * 256).decode().rstrip("="),
                           "e": "AQAB", "created": "2026-11-01"}]},
    }
