"""Command line entry point."""
from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

from .config import DEFAULT_POLICY, check_config, load_config
from .findings import SEVERITIES, sev_rank
from .report import to_json, to_sarif, to_text
from .tokens import check_token, read_tokens


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="jwtlint", description="Audit JWT settings and sample tokens.")
    ap.add_argument("--config", help="JWT settings file (.json or .toml)")
    ap.add_argument("--tokens", help="file with one sample token per line")
    ap.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    ap.add_argument("--output", help="write the report here instead of stdout")
    ap.add_argument("--fail-on", choices=SEVERITIES + ("never",), default="high",
                    help="exit 1 if any finding is at or above this severity (default: high)")
    ap.add_argument("--today", type=date.fromisoformat,
                    help="date used for key-age checks, YYYY-MM-DD (default: today)")
    a = ap.parse_args(argv)
    if not a.config and not a.tokens:
        ap.error("give --config, --tokens or both")

    findings, allowed, max_ttl = [], None, DEFAULT_POLICY["max_access_ttl_seconds"]
    if a.config:
        cfg = load_config(a.config)
        allowed = [str(x) for x in cfg.get("algorithms", [])] or None
        max_ttl = (cfg.get("policy") or {}).get("max_access_ttl_seconds", max_ttl)
        findings += check_config(cfg, today=a.today, source=Path(a.config).name)
    if a.tokens:
        name = Path(a.tokens).name
        for n, tok in read_tokens(a.tokens):
            findings += check_token(tok, allowed, max_ttl, where=f"{name}:{n}")

    render = {"text": to_text, "json": to_json, "sarif": to_sarif}[a.format]
    out = render(findings)
    if a.output:
        Path(a.output).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out if out.endswith("\n") else out + "\n")
    if a.fail_on == "never":
        return 0
    return 1 if any(sev_rank(f.severity) >= sev_rank(a.fail_on) for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
