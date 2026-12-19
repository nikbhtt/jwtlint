from datetime import date

from jwtlint.config import check_config

TODAY = date(2026, 12, 19)


def rules(fs):
    return sorted(f.rule for f in fs)


def test_good_config_is_clean(good_cfg):
    assert check_config(good_cfg, today=TODAY) == []


def test_alg_none_is_critical(good_cfg):
    good_cfg["algorithms"].append("none")
    fs = check_config(good_cfg, today=TODAY)
    assert [f.rule for f in fs] == ["JWT001"]
    assert fs[0].severity == "critical"


def test_mixed_algorithm_families_flagged(good_cfg):
    good_cfg["algorithms"] = ["RS256", "HS256"]
    good_cfg["secret_env"] = "JWT_SECRET"
    assert rules(check_config(good_cfg, today=TODAY)) == ["JWT003"]


def test_short_placeholder_secret_and_literal_secret():
    cfg = {"algorithms": ["HS512"], "secret": "changeme", "issuer": "i", "audience": "a"}
    fs = check_config(cfg, today=TODAY)
    assert rules(fs) == ["JWT002", "JWT010"]
    weak = next(f for f in fs if f.rule == "JWT002")
    assert "needs 64" in weak.message and "placeholder" in weak.message


def test_env_reference_secret_is_accepted():
    cfg = {"algorithms": ["HS256"], "secret": "${JWT_SECRET}", "issuer": "i", "audience": "a"}
    assert check_config(cfg, today=TODAY) == []


def test_long_random_literal_secret_only_flags_storage():
    cfg = {"algorithms": ["HS256"], "secret": "q8Vz3Lr0x9TbN2mWc7Yh5Kd1Fs4Gj6Pa", "issuer": "i", "audience": "a"}
    assert rules(check_config(cfg, today=TODAY)) == ["JWT010"]


def test_disabled_verification_severity(good_cfg):
    good_cfg["verify"] = {"signature": False, "aud": False}
    fs = {f.where.split(":")[1]: f.severity for f in check_config(good_cfg, today=TODAY)}
    assert fs == {"verify.signature": "critical", "verify.aud": "high"}


def test_lifetimes_leeway_and_policy_override(good_cfg):
    good_cfg.update(access_token_ttl_seconds=7200, leeway_seconds=300)
    assert rules(check_config(good_cfg, today=TODAY)) == ["JWT005", "JWT006"]
    relaxed = {"max_access_ttl_seconds": 7200, "max_leeway_seconds": 300}
    assert check_config(good_cfg, policy=relaxed, today=TODAY) == []


def test_weak_rsa_key_missing_kid_and_old_key(good_cfg):
    key = good_cfg["jwks"]["keys"][0]
    key["n"] = key["n"][:171]  # about 128 bytes -> 1024-bit modulus
    del key["kid"]
    key["created"] = "2026-01-01"
    fs = check_config(good_cfg, today=TODAY)
    assert rules(fs) == ["JWT008", "JWT009", "JWT009"]
    assert any("352 days" in f.message for f in fs)


def test_retired_old_key_is_not_flagged(good_cfg):
    good_cfg["jwks"]["keys"][0].update(created="2025-01-01", status="retired")
    assert check_config(good_cfg, today=TODAY) == []


def test_missing_issuer_and_audience(good_cfg):
    del good_cfg["issuer"]
    good_cfg["audience"] = ""
    assert rules(check_config(good_cfg, today=TODAY)) == ["JWT007", "JWT007"]
