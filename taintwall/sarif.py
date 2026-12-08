"""SARIF 2.1.0 export, so findings show up in GitHub code scanning."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from . import __version__
from .labels import Severity
from .scanner import RULES, Finding

_LEVEL = {
    Severity.INFO: "note",
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}
_SCORE = {Severity.INFO: "0.0", Severity.LOW: "3.0", Severity.MEDIUM: "5.5",
          Severity.HIGH: "8.0", Severity.CRITICAL: "9.5"}


def to_sarif(findings: Sequence[Finding], artifact: str = "taintwall.toml") -> dict[str, Any]:
    used = sorted({f.rule for f in findings})
    rules = [
        {
            "id": rid,
            "name": RULES[rid].name,
            "shortDescription": {"text": RULES[rid].summary},
            "defaultConfiguration": {"level": _LEVEL[RULES[rid].severity]},
            "properties": {"security-severity": _SCORE[RULES[rid].severity],
                           "tags": ["security", "mcp", "prompt-injection"]},
        }
        for rid in used
    ]
    results = [
        {
            "ruleId": f.rule,
            "ruleIndex": used.index(f.rule),
            "level": _LEVEL[f.severity],
            "message": {"text": f"{f.server}.{f.tool} ({f.location}): {f.message}"
                        + (f" — {f.evidence}" if f.evidence else "")},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": artifact}},
                "logicalLocations": [{"name": f.tool, "fullyQualifiedName":
                                      f"{f.server}.{f.tool}", "kind": "function"}],
            }],
            "partialFingerprints": {"taintwall/v1": f"{f.rule}:{f.server}:{f.tool}:{f.location}"},
        }
        for f in findings
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "taintwall", "version": __version__,
                                "informationUri": "https://github.com/sara-tavakoli/taintwall",
                                "rules": rules}},
            "results": results,
        }],
    }
