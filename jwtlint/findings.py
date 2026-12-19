"""Finding model and the rule catalogue."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict

SEVERITIES = ("low", "medium", "high", "critical")


def sev_rank(sev: str) -> int:
    return SEVERITIES.index(sev)


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    fix: str


RULES: dict[str, Rule] = {r.id: r for r in [
    Rule("JWT001", "Algorithm 'none' is accepted", "critical",
         "Remove 'none' from the allowed algorithms. Tokens without a signature must always be rejected."),
    Rule("JWT002", "HMAC secret is too short or a known placeholder", "high",
         "Use a random secret at least as long as the hash output (32 bytes for HS256, 48 for HS384, 64 for HS512), loaded from a secret store."),
    Rule("JWT003", "Symmetric and asymmetric algorithms are both allowed", "high",
         "Allow one algorithm family per key. Mixing HS* with RS*/ES*/PS* enables algorithm-confusion attacks where a public key is used as an HMAC secret."),
    Rule("JWT004", "A verification step is switched off", "critical",
         "Turn signature, expiry, audience and issuer verification back on. Disable them only in tests."),
    Rule("JWT005", "Token lifetime is longer than policy", "medium",
         "Shorten access tokens (15-60 minutes is typical) and use refresh tokens with rotation for long sessions."),
    Rule("JWT006", "Clock-skew leeway is too large", "low",
         "Keep leeway at a few seconds to a couple of minutes. Large leeway extends the life of expired tokens."),
    Rule("JWT007", "Expected audience or issuer is not configured", "medium",
         "Set the expected 'aud' and 'iss' so tokens minted for another service or tenant are rejected."),
    Rule("JWT008", "Signing key is too weak", "high",
         "Use RSA keys of at least 2048 bits (3072 recommended) or EC P-256 or stronger."),
    Rule("JWT009", "Key rotation is missing or overdue", "medium",
         "Give every key a 'kid', publish keys through a JWKS, and rotate signing keys on a schedule (for example every 90 days)."),
    Rule("JWT010", "Secret is written into the config file", "high",
         "Reference the secret through an environment variable or secret manager instead of storing it in the config."),
    Rule("JWT011", "Token is missing a required claim", "medium",
         "Always issue 'exp', 'iat', 'iss' and 'aud' so every service can validate the token on its own."),
    Rule("JWT012", "Token header points to a remote key or embeds a key", "high",
         "Ignore 'jku', 'x5u' and 'jwk' header values from tokens. Load verification keys only from your own trusted JWKS URL."),
    Rule("JWT013", "Token carries sensitive data in readable claims", "high",
         "JWT payloads are only base64-encoded. Keep passwords, card numbers and government IDs out of claims."),
    Rule("JWT014", "Token uses an algorithm outside the allowed list", "high",
         "Issue tokens only with algorithms the verifier allows, and pin the verifier to that list."),
    Rule("JWT015", "Token could not be parsed", "low",
         "Check the token format: three base64url parts separated by dots, with JSON header and payload."),
]}


@dataclass
class Finding:
    rule: str
    message: str
    where: str
    severity: str = ""
    title: str = ""
    fix: str = ""
    extra: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        r = RULES[self.rule]
        self.severity = self.severity or r.severity
        self.title = r.title
        self.fix = r.fix

    def to_dict(self) -> dict:
        return asdict(self)
