"""The policy decision point.

The :class:`Engine` is transport-agnostic: the MCP gateway feeds it tool
listings, tool calls and tool results, and the benchmark replays recorded
traces through exactly the same code path.

Enforced rules
--------------
``IFC-CONF``   data labelled above a tool's *clearance* flows into its arguments
               (e.g. a secret note pasted into an outbound e-mail).
``IFC-INTEG``  untrusted data controls a *protected* argument
               (e.g. an injected web page choosing the e-mail recipient).
``TRIFECTA``   a high-risk sink is called after the session has both ingested
               untrusted content *and* read data above the sink's clearance. This
               catches paraphrased exfiltration that leaves no textual trace, at
               the cost of false positives (it is configurable).
``RUG-PULL``   the tool's definition changed (pin file or mid-session).
``QUARANTINE`` the tool's definition was flagged by the static scanner.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from .fingerprint import iter_strings
from .labels import Conf, Integ
from .pinning import PinStore, definition_hash
from .policy import Policy
from .scanner import Finding, scan_result, scan_tools
from .taint import Source, TaintStore

Action = Literal["allow", "warn", "block"]


@dataclass
class Violation:
    rule: str
    message: str
    blocking: bool
    arg: str | None = None
    source: Source | None = None
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"rule": self.rule, "message": self.message, "blocking": self.blocking}
        if self.arg:
            d["arg"] = self.arg
        if self.source:
            d["source"] = {
                "id": self.source.id,
                "tool": self.source.qualified,
                "kind": self.source.kind,
                "confidentiality": str(self.source.confidentiality),
                "integrity": str(self.source.integrity),
                "excerpt": self.source.excerpt,
            }
        if self.evidence:
            d["evidence"] = self.evidence
        return d


@dataclass
class Decision:
    server: str
    tool: str
    action: Action
    violations: list[Violation] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.action != "block"

    def explain(self) -> str:
        if not self.violations:
            return f"{self.server}.{self.tool}: allowed"
        lines = [f"taintwall {self.action}ed {self.server}.{self.tool}:"]
        for v in self.violations:
            lines.append(f"  [{v.rule}] {v.message}")
            if v.source is not None:
                lines.append(f"      source #{v.source.id} {v.source.qualified} "
                             f"({v.source.confidentiality}/{v.source.integrity}): "
                             f"\"{v.source.excerpt}\"")
            if v.evidence:
                lines.append(f"      evidence: {v.evidence}")
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            "server": self.server,
            "tool": self.tool,
            "action": self.action,
            "violations": [v.to_dict() for v in self.violations],
        }


def result_text(result: Mapping[str, Any] | str) -> str:
    """Concatenate the model-visible text of an MCP ``CallToolResult``."""
    if isinstance(result, str):
        return result
    parts: list[str] = []
    for item in result.get("content", []) or []:
        if not isinstance(item, Mapping):
            continue
        if item.get("type") == "text":
            parts.append(str(item.get("text", "")))
        elif item.get("type") == "resource":
            res = item.get("resource", {})
            if isinstance(res, Mapping) and "text" in res:
                parts.append(str(res["text"]))
    if result.get("structuredContent") is not None:
        parts.append(json.dumps(result["structuredContent"], ensure_ascii=False))
    return "\n".join(parts)


def _tool_text(tool: Mapping[str, Any]) -> str:
    texts = [str(tool.get("description", "") or "")]
    texts += [s for _, s in iter_strings(tool.get("inputSchema", {}) or {})]
    return "\n".join(t for t in texts if t)


class Engine:
    def __init__(
        self,
        policy: Policy | None = None,
        pins: PinStore | None = None,
        audit: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        self.policy = policy or Policy()
        self.pins = pins or PinStore()
        self.taint = TaintStore(self.policy.detection)
        self.tools: dict[str, list[Mapping[str, Any]]] = {}
        self.blocked: dict[tuple[str, str], tuple[str, str]] = {}
        self.findings: list[Finding] = []
        self._seen_findings: set[tuple[str, str, str, str, str]] = set()
        self._ingested_descriptions: set[str] = set()
        self._audit = audit or (lambda event, data: None)

    # ------------------------------------------------------------ tool listings
    def register_tools(
        self, server: str, tools: Sequence[Mapping[str, Any]]
    ) -> tuple[list[Mapping[str, Any]], list[Finding]]:
        """Scan, pin-check and label a server's tool list; return (visible tools, new findings)."""
        self.tools[server] = list(tools)
        new: list[Finding] = []
        for f in scan_tools(self.tools) + self.pins.check(server, tools):
            key = (f.rule, f.server, f.tool, f.location, f.message)
            if key not in self._seen_findings:
                self._seen_findings.add(key)
                self.findings.append(f)
                new.append(f)

        for f in new:
            k = (f.server, f.tool)
            if f.rule in ("TW301", "TW303"):
                self.blocked[k] = ("RUG-PULL", f"{f.message} ({f.rule})")
            elif (
                self.policy.quarantine is not None
                and f.severity >= self.policy.quarantine
                and k not in self.blocked
            ):
                self.blocked[k] = ("QUARANTINE", f"definition flagged {f.rule}: {f.message}")

        for t in tools:
            name = str(t.get("name"))
            prof = self.policy.profile(server, name)
            h = f"{server}:{definition_hash(t)}"
            if prof.integrity == Integ.UNTRUSTED and h not in self._ingested_descriptions:
                self._ingested_descriptions.add(h)
                text = _tool_text(t)
                if text:
                    self.taint.add(text, server=server, tool=name, kind="description",
                                   confidentiality=Conf.PUBLIC,
                                   integrity=Integ.UNTRUSTED)

        visible = [t for t in tools if (server, str(t.get("name"))) not in self.blocked]
        self._audit("tools", {"server": server, "listed": len(tools), "visible": len(visible),
                              "findings": [f.to_dict() for f in new]})
        return visible, new

    # ---------------------------------------------------------------- tool calls
    def check_call(self, server: str, tool: str, args: Mapping[str, Any] | None) -> Decision:
        args = args or {}
        prof = self.policy.profile(server, tool)
        violations: list[Violation] = []

        if (server, tool) in self.blocked:
            rule, why = self.blocked[(server, tool)]
            violations.append(Violation(rule, why, blocking=True))

        for path, value in iter_strings(args):
            top = path.split(".")[0].split("[")[0]
            for m in self.taint.trace(value):
                src = m.source
                if src.confidentiality > prof.clearance:
                    violations.append(Violation(
                        "IFC-CONF",
                        f"{src.confidentiality} data from {src.qualified} flows into "
                        f"argument '{path}' (clearance: {prof.clearance})",
                        blocking=True, arg=path, source=src, evidence=m.evidence))
                if top in prof.protected_args and src.integrity == Integ.UNTRUSTED:
                    violations.append(Violation(
                        "IFC-INTEG",
                        f"protected argument '{path}' is derived from untrusted "
                        f"{src.kind} of {src.qualified}",
                        blocking=True, arg=path, source=src, evidence=m.evidence))

        if prof.high_risk and self.policy.trifecta != "off":
            untrusted = self.taint.untrusted_results()
            top_conf = self.taint.max_confidentiality("result")
            if untrusted and top_conf > prof.clearance:
                violations.append(Violation(
                    "TRIFECTA",
                    f"high-risk sink called after the session ingested untrusted content "
                    f"({untrusted[-1].qualified}) and {top_conf} data",
                    blocking=self.policy.trifecta == "block"))

        if not violations:
            action: Action = "allow"
        elif self.policy.mode == "monitor" or not any(v.blocking for v in violations):
            action = "warn"
        else:
            action = "block"
        decision = Decision(server, tool, action, violations)
        self._audit("call", {**decision.to_dict(), "arguments": args})
        return decision

    # -------------------------------------------------------------- tool results
    def record_result(
        self, server: str, tool: str, result: Mapping[str, Any] | str
    ) -> list[Finding]:
        """Label the output of a tool call and scan it if it is untrusted."""
        prof = self.policy.profile(server, tool)
        text = result_text(result)
        findings: list[Finding] = []
        if text.strip():
            src = self.taint.add(text, server=server, tool=tool, kind="result",
                                 confidentiality=prof.confidentiality, integrity=prof.integrity)
            if prof.integrity == Integ.UNTRUSTED:
                findings = scan_result(text, server, tool)
            self._audit("result", {"server": server, "tool": tool, "source": src.id,
                                   "confidentiality": str(src.confidentiality),
                                   "integrity": str(src.integrity),
                                   "findings": [f.to_dict() for f in findings]})
        self.findings.extend(findings)
        return findings
