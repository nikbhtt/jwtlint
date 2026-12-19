# jwtlint

Audit the JWT settings and sample tokens of your own services before an attacker does.

JWT bugs are rarely in the library. They are in the settings around it: `none` left in the allowed
algorithms, an HMAC secret called `changeme`, HS256 and RS256 accepted side by side, expiry checks
turned off "temporarily", day-long access tokens, a signing key nobody has rotated in two years, or a
password sitting in a claim. jwtlint reads a small settings file and a list of sample tokens and
reports each of these with a severity and a fix. It runs as a CLI or a CI gate and writes text, JSON
or SARIF (for GitHub code scanning).

It only reads and decodes. It never verifies signatures, guesses secrets or contacts a server.

## Quick start

```bash
pip install -e ".[test]"
jwtlint --config examples/weak.json --tokens examples/tokens.txt
jwtlint --config examples/good.json          # no findings, exit 0
jwtlint --config jwt.toml --format sarif --output jwtlint.sarif
```

Example output (shortened):

```
[CRITICAL] JWT001 weak.json:algorithms: Algorithm 'none' is accepted ('none' is in algorithms)
[CRITICAL] JWT004 weak.json:verify.exp: A verification step is switched off (verify.exp is false)
[HIGH    ] JWT002 weak.json:secret: HMAC secret is too short or a known placeholder (8 bytes, needs 32; known placeholder value)
[HIGH    ] JWT003 weak.json:algorithms: Symmetric and asymmetric algorithms are both allowed (allowed: HS256, RS256)
[HIGH    ] JWT012 tokens.txt:5: Token header points to a remote key or embeds a key (header contains 'jku')
[HIGH    ] JWT013 tokens.txt:6: Token carries sensitive data in readable claims (claim 'profile.password' looks sensitive)
...
summary: 3 critical, 9 high, 5 medium, 3 low
```

Exit code is 1 when any finding is at or above `--fail-on` (default `high`), so a pull request that
weakens the settings fails CI.

## Settings file

JSON or TOML, describing what your verifier accepts:

```json
{
  "algorithms": ["RS256"],
  "issuer": "https://auth.example.test",
  "audience": "billing-api",
  "secret": "${JWT_SECRET}",
  "access_token_ttl_seconds": 900,
  "refresh_token_ttl_seconds": 1209600,
  "leeway_seconds": 30,
  "verify": {"signature": true, "exp": true, "aud": true, "iss": true},
  "jwks": {"keys": [{"kty": "RSA", "kid": "2026-11", "n": "...", "e": "AQAB", "created": "2026-11-01"}]},
  "policy": {"max_access_ttl_seconds": 3600}
}
```

`secret` may be a literal (flagged) or a reference such as `${JWT_SECRET}`, `env:...`, `vault:...`,
`ssm:...` or `secretsmanager:...`. The optional `policy` block overrides the default limits.

## Rules

| Rule | What it catches | Severity |
|---|---|---|
| JWT001 | `none` allowed, or an unsigned sample token | critical |
| JWT002 | HMAC secret shorter than the hash output, low entropy, or a known placeholder | high |
| JWT003 | HS* and RS*/ES*/PS* allowed together (algorithm confusion) | high |
| JWT004 | signature, exp, aud, iss or nbf verification switched off | critical / high |
| JWT005 | access or refresh token lifetime over policy | medium / low |
| JWT006 | clock-skew leeway over policy | low |
| JWT007 | no expected audience or issuer | medium |
| JWT008 | RSA key under 2048 bits, or a non-approved EC curve | high |
| JWT009 | key without `kid`, no JWKS, or an active key older than policy | medium |
| JWT010 | secret stored in the config file, or symmetric key in the JWKS | high |
| JWT011 | token missing exp, iat, iss or aud | high / medium |
| JWT012 | token header carries `jku`, `x5u` or `jwk` | high |
| JWT013 | sensitive claim names, or a Luhn-valid card number in a claim | high |
| JWT014 | token algorithm outside the allowed list | high |
| JWT015 | token cannot be parsed | low |

## Design choices

- **Settings, not code.** Every framework stores JWT options differently, so jwtlint audits a small
  neutral settings file you export or write once. That keeps it framework-agnostic and easy to run in CI.
- **No cracking.** Secret strength is judged from length, a placeholder list and an entropy estimate
  of the configured value. Tokens are decoded only. This keeps the tool safe to run anywhere.
- **Card numbers use a Luhn check**, so order IDs and phone numbers in claims don't raise false alarms.
- **Reproducible key-age checks.** `--today` pins the date used for rotation rules, so CI results
  don't change from one day to the next.
- **Standard library only**, Python 3.11+ (TOML support comes from `tomllib`).

## Tests

```bash
pytest -q   # 24 tests
```

CI runs the tests on Python 3.11 and 3.12 and checks that the good example passes the gate and the
weak example fails it.

All example data is synthetic: random key material, placeholder secrets and a public test card number.

## License

MIT
