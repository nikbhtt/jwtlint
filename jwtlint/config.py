"""Checks on a service's JWT settings file (JSON or TOML)."""
from __future__ import annotations

import base64
import json
import math
import re
from datetime import date, datetime
from pathlib import Path
from typing import Any

from .findings import Finding

HMAC_MIN = {"HS256": 32, "HS384": 48, "HS512": 64}
SYMMETRIC = re.compile(r"^HS\d+$")
ASYMMETRIC = re.compile(r"^(RS|PS|ES)\d+$|^EdDSA$")
PLACEHOLDERS = {"secret", "changeme", "change-me", "password", "jwtsecret", "jwt_secret",
                "your-256-bit-secret", "mysecret", "supersecret", "default", "test", "dev",
                "secretkey", "secret_key", "replace-me", "replaceme", "todo"}
ENV_REF = re.compile(r"^\$\{?[A-Z_][A-Z0-9_]*\}?$|^env:|^vault:|^secretsmanager:|^ssm:")

DEFAULT_POLICY = {
    "max_access_ttl_seconds": 3600,
    "max_refresh_ttl_seconds": 30 * 86400,
    "max_leeway_seconds": 120,
    "max_key_age_days": 90,
    "min_rsa_bits": 2048,
}


def load_config(path: str | Path) -> dict:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".toml":
        import tomllib
        return tomllib.loads(text)
    return json.loads(text)


def _entropy_bits(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    h = -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())
    return h * len(s)


def _b64url_len(n: str) -> int:
    pad = "=" * (-len(n) % 4)
    return len(base64.urlsafe_b64decode(n + pad))


def _as_date(v: Any) -> date | None:
    if isinstance(v, datetime):
        return v.date()
    if isinstance(v, date):
        return v
    if isinstance(v, str):
        try:
            return date.fromisoformat(v[:10])
        except ValueError:
            return None
    return None


def check_config(cfg: dict, policy: dict | None = None, today: date | None = None,
                 source: str = "config") -> list[Finding]:
    pol = {**DEFAULT_POLICY, **(policy or cfg.get("policy") or {})}
    today = today or date.today()
    out: list[Finding] = []
    algs = [str(a) for a in cfg.get("algorithms", [])]
    where = lambda key: f"{source}:{key}"  # noqa: E731

    if any(a.lower() == "none" for a in algs):
        out.append(Finding("JWT001", "'none' is in algorithms", where("algorithms")))
    sym = [a for a in algs if SYMMETRIC.match(a)]
    asym = [a for a in algs if ASYMMETRIC.match(a)]
    if sym and asym:
        out.append(Finding("JWT003", f"allowed: {', '.join(sym + asym)}", where("algorithms")))

    secret = cfg.get("secret")
    if sym and secret is None and not cfg.get("secret_env"):
        out.append(Finding("JWT002", "HMAC algorithm allowed but no secret or secret_env is set", where("secret")))
    if isinstance(secret, str) and secret:
        if ENV_REF.match(secret):
            pass
        else:
            out.append(Finding("JWT010", "literal secret found in the config file", where("secret")))
            need = max((HMAC_MIN.get(a, 32) for a in sym), default=32)
            raw_len = len(secret.encode())
            weak = secret.lower() in PLACEHOLDERS or _entropy_bits(secret) < 128
            if raw_len < need or weak:
                why = []
                if raw_len < need:
                    why.append(f"{raw_len} bytes, needs {need}")
                if secret.lower() in PLACEHOLDERS:
                    why.append("known placeholder value")
                elif _entropy_bits(secret) < 128:
                    why.append(f"about {int(_entropy_bits(secret))} bits of entropy")
                out.append(Finding("JWT002", "; ".join(why), where("secret")))

    verify = cfg.get("verify", {})
    for k in ("signature", "exp", "aud", "iss", "nbf"):
        if verify.get(k) is False:
            sev = "critical" if k in ("signature", "exp") else "high"
            out.append(Finding("JWT004", f"verify.{k} is false", where(f"verify.{k}"), severity=sev))

    if not cfg.get("audience"):
        out.append(Finding("JWT007", "no expected audience", where("audience")))
    if not cfg.get("issuer"):
        out.append(Finding("JWT007", "no expected issuer", where("issuer")))

    ttl = cfg.get("access_token_ttl_seconds")
    if isinstance(ttl, (int, float)) and ttl > pol["max_access_ttl_seconds"]:
        out.append(Finding("JWT005", f"access tokens live {int(ttl)}s, policy max {pol['max_access_ttl_seconds']}s",
                           where("access_token_ttl_seconds")))
    rttl = cfg.get("refresh_token_ttl_seconds")
    if isinstance(rttl, (int, float)) and rttl > pol["max_refresh_ttl_seconds"]:
        out.append(Finding("JWT005", f"refresh tokens live {int(rttl)}s, policy max {pol['max_refresh_ttl_seconds']}s",
                           where("refresh_token_ttl_seconds"), severity="low"))
    lw = cfg.get("leeway_seconds")
    if isinstance(lw, (int, float)) and lw > pol["max_leeway_seconds"]:
        out.append(Finding("JWT006", f"leeway {int(lw)}s, policy max {pol['max_leeway_seconds']}s", where("leeway_seconds")))

    keys = (cfg.get("jwks") or {}).get("keys", [])
    if asym and not keys:
        out.append(Finding("JWT009", "asymmetric algorithms allowed but no JWKS keys listed", where("jwks")))
    for i, k in enumerate(keys):
        kid = k.get("kid")
        loc = where(f"jwks.keys[{kid or i}]")
        if k.get("kty") == "RSA" and k.get("n"):
            bits = _b64url_len(k["n"]) * 8
            if bits < pol["min_rsa_bits"]:
                out.append(Finding("JWT008", f"RSA key is {bits} bits", loc))
        if k.get("kty") == "EC" and k.get("crv") not in ("P-256", "P-384", "P-521"):
            out.append(Finding("JWT008", f"EC curve {k.get('crv')} is not an approved curve", loc))
        if k.get("kty") == "oct":
            out.append(Finding("JWT010", "symmetric key material published in the JWKS", loc))
        if not kid:
            out.append(Finding("JWT009", "key has no kid", loc))
        created = _as_date(k.get("created"))
        if created and (today - created).days > pol["max_key_age_days"] and k.get("status", "active") == "active":
            out.append(Finding("JWT009", f"active key is {(today - created).days} days old", loc))
    return out
