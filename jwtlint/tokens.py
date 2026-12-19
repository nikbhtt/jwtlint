"""Checks on sample tokens. Tokens are decoded, never verified or cracked."""
from __future__ import annotations

import base64
import binascii
import json
import re
from pathlib import Path

from .findings import Finding

SENSITIVE = re.compile(r"pass(word|wd)?|pwd|secret|ssn|pan_?(no|number)?|aadhaar|card(_?number)?|cvv|pin$|dob|"
                       r"date_?of_?birth|national_?id|passport", re.I)
CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
REQUIRED = ("exp", "iat", "iss", "aud")


def _b64json(part: str) -> dict:
    pad = "=" * (-len(part) % 4)
    raw = base64.urlsafe_b64decode(part + pad)
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise ValueError("not a JSON object")
    return obj


def decode(token: str) -> tuple[dict, dict]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError(f"expected 3 parts, got {len(parts)}")
    return _b64json(parts[0]), _b64json(parts[1])


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def _walk(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk(v, f"{prefix}.{k}" if prefix else k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk(v, f"{prefix}[{i}]")
    else:
        yield prefix, obj


def check_token(token: str, allowed_algs: list[str] | None = None, max_ttl: int = 3600,
                where: str = "token") -> list[Finding]:
    try:
        header, payload = decode(token)
    except (ValueError, binascii.Error, UnicodeDecodeError) as e:
        return [Finding("JWT015", str(e), where)]
    out: list[Finding] = []
    alg = str(header.get("alg", ""))
    if alg.lower() == "none" or (alg and token.strip().endswith(".")):
        out.append(Finding("JWT001", f"token signed with alg={alg or 'missing'}", where))
    elif allowed_algs and alg not in allowed_algs:
        out.append(Finding("JWT014", f"alg {alg} not in {allowed_algs}", where))
    for h in ("jku", "x5u", "jwk"):
        if h in header:
            out.append(Finding("JWT012", f"header contains '{h}'", where))
    missing = [c for c in REQUIRED if c not in payload]
    if missing:
        sev = "high" if "exp" in missing else "medium"
        out.append(Finding("JWT011", "missing " + ", ".join(missing), where, severity=sev))
    exp, iat = payload.get("exp"), payload.get("iat")
    if isinstance(exp, (int, float)) and isinstance(iat, (int, float)) and exp - iat > max_ttl:
        out.append(Finding("JWT005", f"lifetime {int(exp - iat)}s, policy max {max_ttl}s", where))
    for path, value in _walk(payload):
        leaf = path.rsplit(".", 1)[-1].split("[")[0]
        if SENSITIVE.search(leaf):
            out.append(Finding("JWT013", f"claim '{path}' looks sensitive", where))
            continue
        if isinstance(value, str):
            m = CARD.search(value)
            if m and _luhn(re.sub(r"\D", "", m.group())):
                out.append(Finding("JWT013", f"claim '{path}' contains a card-like number", where))
    return out


def read_tokens(path: str | Path) -> list[tuple[int, str]]:
    rows = []
    for n, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if line and not line.startswith("#"):
            rows.append((n, line))
    return rows
