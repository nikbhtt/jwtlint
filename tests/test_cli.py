import json
import subprocess
import sys
from pathlib import Path

from jwtlint.cli import main

EX = Path(__file__).resolve().parents[1] / "examples"


def test_weak_example_fails_and_good_passes(capsys):
    assert main(["--config", str(EX / "weak.json"), "--tokens", str(EX / "tokens.txt")]) == 1
    assert "summary:" in capsys.readouterr().out
    assert main(["--config", str(EX / "good.json"), "--today", "2026-12-19"]) == 0


def test_fail_on_threshold(tmp_path):
    cfg = tmp_path / "c.json"
    cfg.write_text(json.dumps({"algorithms": ["RS256"], "issuer": "i", "audience": "a",
                               "leeway_seconds": 999, "jwks": {"keys": [{"kty": "EC", "crv": "P-256", "kid": "k"}]}}))
    assert main(["--config", str(cfg)]) == 0  # only a low finding
    assert main(["--config", str(cfg), "--fail-on", "low"]) == 1


def test_sarif_output_is_valid_shape(tmp_path):
    out = tmp_path / "r.sarif"
    main(["--config", str(EX / "weak.json"), "--tokens", str(EX / "tokens.txt"),
          "--format", "sarif", "--output", str(out), "--fail-on", "never"])
    doc = json.loads(out.read_text())
    run = doc["runs"][0]
    ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert doc["version"] == "2.1.0" and {res["ruleId"] for res in run["results"]} <= ids
    lines = [r["locations"][0]["physicalLocation"].get("region", {}).get("startLine") for r in run["results"]
             if r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "tokens.txt"]
    assert 3 in lines


def test_toml_config_and_module_entry(tmp_path):
    cfg = tmp_path / "jwt.toml"
    cfg.write_text('algorithms = ["HS256", "none"]\nsecret = "env:JWT_SECRET"\nissuer = "i"\naudience = "a"\n')
    r = subprocess.run([sys.executable, "-m", "jwtlint", "--config", str(cfg), "--format", "json"],
                       capture_output=True, text=True, cwd=Path(__file__).resolve().parents[1])
    assert r.returncode == 1
    assert [f["rule"] for f in json.loads(r.stdout)["findings"]] == ["JWT001"]
