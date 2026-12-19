from jwtlint.tokens import check_token, decode

BASE = {"iss": "i", "aud": "a", "iat": 1000, "exp": 1900}


def rules(fs):
    return sorted(f.rule for f in fs)


def test_clean_token(make_token):
    assert check_token(make_token({"alg": "RS256"}, BASE), ["RS256"]) == []


def test_decode_roundtrip(make_token):
    h, p = decode(make_token({"alg": "HS256", "kid": "k"}, BASE))
    assert h["kid"] == "k" and p["exp"] == 1900


def test_unsigned_token(make_token):
    tok = make_token({"alg": "none"}, BASE, sig="")
    fs = check_token(tok, ["RS256"])
    assert rules(fs) == ["JWT001"]


def test_alg_outside_allow_list(make_token):
    assert rules(check_token(make_token({"alg": "HS256"}, BASE), ["RS256"])) == ["JWT014"]


def test_remote_key_headers(make_token):
    tok = make_token({"alg": "RS256", "jku": "https://x.test/k", "x5u": "https://x.test/c"}, BASE)
    assert rules(check_token(tok)) == ["JWT012", "JWT012"]


def test_missing_exp_is_high(make_token):
    fs = check_token(make_token({"alg": "RS256"}, {"iss": "i", "aud": "a", "iat": 1}))
    assert rules(fs) == ["JWT011"] and fs[0].severity == "high" and "exp" in fs[0].message


def test_long_lifetime(make_token):
    fs = check_token(make_token({"alg": "RS256"}, {**BASE, "exp": 1000 + 86400}), max_ttl=3600)
    assert rules(fs) == ["JWT005"]


def test_sensitive_claims_nested_and_card_numbers(make_token):
    payload = {**BASE, "user": {"Password": "x", "tags": ["card 4111 1111 1111 1111", "order 1234567890123"]}}
    fs = check_token(make_token({"alg": "RS256"}, payload))
    msgs = sorted(f.message for f in fs)
    assert rules(fs) == ["JWT013", "JWT013"]
    assert any("user.Password" in m for m in msgs)
    assert any("user.tags[0]" in m for m in msgs)  # Luhn-valid test card, not the order id


def test_garbage_is_reported_not_raised():
    for bad in ["abc", "a.b.c", "e30.W10.x"]:  # e30 = {}, W10 = [] (payload not an object)
        fs = check_token(bad)
        assert rules(fs) == ["JWT015"]
