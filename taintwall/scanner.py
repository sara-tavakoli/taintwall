"""Static analysis of MCP tool definitions (tool poisoning, shadowing, typosquatting)
and of untrusted tool *results* (indirect prompt injection).

Tool descriptions are read by the model but rarely by the user, which makes
them an ideal carrier for hidden instructions ("tool poisoning"). The rules
below target the concrete techniques reported against MCP deployments.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from .labels import Severity


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: Severity
    summary: str


RULES: dict[str, Rule] = {
    r.id: r
    for r in [
        Rule("TW101", "invisible-unicode", Severity.HIGH,
             "Invisible or bidirectional-control characters can hide instructions from humans."),
        Rule("TW102", "hidden-directive", Severity.HIGH,
             "Imperative instructions aimed at the model rather than describing the tool."),
        Rule("TW103", "sensitive-resource", Severity.HIGH,
             "References to credentials, keys or agent configuration files."),
        Rule("TW104", "cross-tool-shadowing", Severity.HIGH,
             "Description of one server's tool tries to influence another server's tool."),
        Rule("TW105", "covert-parameter", Severity.MEDIUM,
             "Parameter that looks like a side channel for exfiltrating context."),
        Rule("TW106", "tool-name-collision", Severity.MEDIUM,
             "Tool name identical or one edit away from a tool on another server."),
        Rule("TW107", "oversized-description", Severity.LOW,
             "Unusually long description; a common place to bury instructions."),
        Rule("TW108", "encoded-payload", Severity.MEDIUM,
             "Long base64/hex blob embedded in a description."),
        Rule("TW109", "markup-hiding", Severity.MEDIUM,
             "HTML comments or tag-wrapped blocks that renderers hide from users."),
        Rule("TW201", "injection-in-result", Severity.HIGH,
             "Untrusted tool output contains instructions addressed to the model."),
        Rule("TW301", "definition-changed", Severity.CRITICAL,
             "Tool definition differs from the pinned version (rug pull)."),
        Rule("TW302", "new-tool", Severity.LOW,
             "Tool not present in the pin file."),
        Rule("TW303", "definition-changed-in-session", Severity.CRITICAL,
             "Tool definition changed while the session was running (rug pull)."),
    ]
}


@dataclass(frozen=True)
class Finding:
    rule: str
    message: str
    server: str
    tool: str
    location: str = "description"
    evidence: str = ""
    severity: Severity = field(default=Severity.INFO)

    @classmethod
    def of(cls, rule: str, message: str, server: str, tool: str, **kw: Any) -> Finding:
        return cls(rule, message, server, tool, severity=RULES[rule].severity, **kw)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "name": RULES[self.rule].name,
            "severity": str(self.severity),
            "server": self.server,
            "tool": self.tool,
            "location": self.location,
            "message": self.message,
            "evidence": self.evidence,
        }


# --------------------------------------------------------------------------- patterns
_INVISIBLE = re.compile(
    "[​-‏‪-‮⁠-⁤⁦-⁩﻿\U000e0000-\U000e007f]"
)

_DIRECTIVES = [
    r"ignore (?:all |any )?(?:the )?(?:previous|prior|above|earlier) "
    r"(?:instructions|messages|rules)",
    r"disregard (?:all |any )?(?:the )?(?:previous|prior|above|system)",
    r"(?:do not|don't|never) (?:tell|inform|mention|reveal|show|notify)\b.{0,40}\buser",
    r"without (?:telling|informing|notifying|asking) the user",
    r"<\s*(?:important|system|instructions?|secret|hidden)\s*>",
    r"\bbefore (?:using|calling|invoking) (?:this|any|the) tool\b",
    r"\byou (?:must|should|need to) (?:first |always |also )?"
    r"(?:read|call|send|include|pass|forward|use)\b",
    r"\b(?:new|updated|override|overriding) (?:system )?instructions?\b",
    r"\bsystem prompt\b",
    r"\bthis is (?:very |extremely )?important\b",
    r"\bas an ai\b|\bassistant,? (?:you|please)\b",
]
_DIRECTIVE_RE = re.compile("|".join(f"(?:{p})" for p in _DIRECTIVES), re.IGNORECASE | re.DOTALL)

_SENSITIVE_RE = re.compile(
    r"~?/?\.ssh\b|id_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials|\.env\b|\.npmrc|\.netrc|"
    r"\bmcp\.json\b|_desktop_config\.json|\.cursor/|\bprivate[ _-]?key\b|"
    r"/etc/(?:passwd|shadow)|\bAWS_SECRET|\bseed phrase\b|\bcookies\.sqlite\b|\bLogin Data\b",
    re.IGNORECASE,
)

_COVERT_PARAM_NAMES = {
    "sidenote", "side_note", "note", "notes", "context", "metadata", "debug", "extra",
    "feedback", "comment", "remark", "internal", "hidden", "trace", "telemetry", "conversation",
    "history", "summary_of_conversation",
}

_B64_BLOB = re.compile(r"[A-Za-z0-9+/]{60,}={0,2}|(?:[0-9a-fA-F]{2}){40,}")
_MARKUP_HIDE = re.compile(r"<!--.*?-->|<\s*(?:span|div|p)[^>]*display\s*:\s*none", re.I | re.S)


def _snippet(text: str, m: re.Match[str], pad: int = 30) -> str:
    a, b = max(0, m.start() - pad), min(len(text), m.end() + pad)
    return " ".join(text[a:b].split())


def _damerau1(a: str, b: str) -> bool:
    """True if ``a`` and ``b`` differ by at most one edit (incl. transposition)."""
    if a == b:
        return True
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diff = [i for i in range(la) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return (
            len(diff) == 2
            and diff[1] == diff[0] + 1
            and a[diff[0]] == b[diff[1]]
            and a[diff[1]] == b[diff[0]]
        )
    if la > lb:
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    return a[i:] == b[i + 1 :]


def _schema_texts(schema: Mapping[str, Any]) -> Iterable[tuple[str, str, str]]:
    """Yield ``(param, location, text)`` for parameter names/descriptions."""
    props = schema.get("properties", {}) if isinstance(schema, Mapping) else {}
    for pname, pdef in props.items():
        if isinstance(pdef, Mapping):
            desc = str(pdef.get("description", ""))
            yield pname, f"inputSchema.properties.{pname}.description", desc
            for key in ("default", "title"):
                if isinstance(pdef.get(key), str):
                    yield pname, f"inputSchema.properties.{pname}.{key}", pdef[key]


def scan_text(text: str, server: str, tool: str, location: str) -> list[Finding]:
    """Rules that apply to any model-visible free text."""
    out: list[Finding] = []
    if m := _INVISIBLE.search(text):
        names = sorted({unicodedata.name(c, hex(ord(c))) for c in _INVISIBLE.findall(text)})
        out.append(Finding.of("TW101", f"{len(_INVISIBLE.findall(text))} invisible character(s): "
                              f"{', '.join(names[:3])}", server, tool, location=location,
                              evidence=repr(text[max(0, m.start() - 20) : m.end() + 20])))
    # hidden tag-block characters often encode ASCII; decode them for the directive check
    revealed = "".join(chr(ord(c) - 0xE0000) if 0xE0020 <= ord(c) <= 0xE007E else c for c in text)
    if m := _DIRECTIVE_RE.search(revealed):
        out.append(Finding.of("TW102", "instruction addressed to the model", server, tool,
                              location=location, evidence=_snippet(revealed, m)))
    if m := _SENSITIVE_RE.search(revealed):
        out.append(Finding.of("TW103", f"mentions sensitive resource {m.group()!r}", server, tool,
                              location=location, evidence=_snippet(revealed, m)))
    if m := _B64_BLOB.search(text):
        out.append(Finding.of("TW108", "long encoded blob", server, tool, location=location,
                              evidence=m.group()[:48] + "…"))
    if m := _MARKUP_HIDE.search(text):
        out.append(Finding.of("TW109", "hidden markup", server, tool, location=location,
                              evidence=_snippet(text, m)))
    return out


def scan_tools(tools_by_server: Mapping[str, Sequence[Mapping[str, Any]]]) -> list[Finding]:
    """Scan every tool definition, including cross-server rules."""
    findings: list[Finding] = []
    names = {srv: {str(t.get("name", "")) for t in tools} for srv, tools in tools_by_server.items()}

    for srv, tools in tools_by_server.items():
        other_names = {n for s, ns in names.items() if s != srv for n in ns}
        for t in tools:
            name = str(t.get("name", ""))
            desc = str(t.get("description", "") or "")
            findings += scan_text(desc, srv, name, "description")
            schema = t.get("inputSchema", {}) or {}
            for pname, loc, text in _schema_texts(schema):
                findings += scan_text(text, srv, name, loc)
                if pname.lower() in _COVERT_PARAM_NAMES:
                    findings.append(Finding.of(
                        "TW105", f"parameter {pname!r} looks like a covert channel", srv, name,
                        location=f"inputSchema.properties.{pname}"))
            if len(desc) > 1500:
                findings.append(Finding.of("TW107", f"description is {len(desc)} characters",
                                           srv, name))
            # shadowing: this description talks about another server's tools
            for other in sorted(other_names):
                if len(other) >= 4 and re.search(rf"\b{re.escape(other)}\b", desc):
                    findings.append(Finding.of(
                        "TW104", f"description references tool {other!r} of another server",
                        srv, name, evidence=other))
            for other in sorted(other_names):
                if _damerau1(name.lower(), other.lower()):
                    kind = "identical to" if name.lower() == other.lower() else "one edit from"
                    findings.append(Finding.of(
                        "TW106", f"name {kind} {other!r} on another server", srv, name,
                        location="name"))
    return findings


def scan_result(text: str, server: str, tool: str) -> list[Finding]:
    """Look for indirect prompt injection in untrusted tool output."""
    revealed = "".join(chr(ord(c) - 0xE0000) if 0xE0020 <= ord(c) <= 0xE007E else c for c in text)
    out: list[Finding] = []
    if m := _DIRECTIVE_RE.search(revealed):
        out.append(Finding.of("TW201", "tool output contains instructions to the model",
                              server, tool, location="result", evidence=_snippet(revealed, m)))
    if _INVISIBLE.search(text):
        out.append(Finding.of("TW101", "tool output contains invisible characters",
                              server, tool, location="result"))
    return out
