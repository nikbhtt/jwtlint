"""Text, JSON and SARIF output."""
from __future__ import annotations

import json
from collections import Counter

from . import __version__
from .findings import RULES, SEVERITIES, Finding, sev_rank

SARIF_LEVEL = {"low": "note", "medium": "warning", "high": "error", "critical": "error"}


def sort_findings(fs: list[Finding]) -> list[Finding]:
    return sorted(fs, key=lambda f: (-sev_rank(f.severity), f.rule, f.where))


def to_text(fs: list[Finding]) -> str:
    if not fs:
        return "jwtlint: no findings\n"
    lines = []
    for f in sort_findings(fs):
        lines.append(f"[{f.severity.upper():8}] {f.rule} {f.where}: {f.title} ({f.message})")
        lines.append(f"           fix: {f.fix}")
    c = Counter(f.severity for f in fs)
    lines.append("")
    lines.append("summary: " + ", ".join(f"{c[s]} {s}" for s in reversed(SEVERITIES) if c[s]))
    return "\n".join(lines) + "\n"


def to_json(fs: list[Finding]) -> str:
    return json.dumps({"tool": "jwtlint", "version": __version__,
                       "findings": [f.to_dict() for f in sort_findings(fs)]}, indent=2)


def to_sarif(fs: list[Finding]) -> str:
    used = sorted({f.rule for f in fs})
    rules = [{"id": r, "name": RULES[r].title, "shortDescription": {"text": RULES[r].title},
              "help": {"text": RULES[r].fix},
              "defaultConfiguration": {"level": SARIF_LEVEL[RULES[r].severity]}} for r in used]
    results = []
    for f in sort_findings(fs):
        uri, _, logical = f.where.partition(":")
        loc = {"physicalLocation": {"artifactLocation": {"uri": uri}}}
        if logical.isdigit():
            loc["physicalLocation"]["region"] = {"startLine": int(logical)}
        elif logical:
            loc["logicalLocations"] = [{"fullyQualifiedName": logical}]
        results.append({"ruleId": f.rule, "level": SARIF_LEVEL[f.severity],
                        "message": {"text": f"{f.title}: {f.message}"}, "locations": [loc]})
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "jwtlint", "version": __version__,
                                         "informationUri": "https://github.com/nikbhtt/jwtlint",
                                         "rules": rules}}, "results": results}]}
    return json.dumps(doc, indent=2)
