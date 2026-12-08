"""Tool-definition pinning (defence against "rug pull" attacks).

An MCP server can silently change a tool's description or schema after the user
approved it. taintwall hashes a canonical form of every definition and compares
it against a pin file (trust-on-first-use) and against what it saw earlier in
the same session.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .scanner import Finding


def definition_hash(tool: Mapping[str, Any]) -> str:
    canonical = {
        "name": tool.get("name"),
        "description": tool.get("description") or "",
        "inputSchema": tool.get("inputSchema") or {},
        "outputSchema": tool.get("outputSchema"),
        "annotations": tool.get("annotations"),
    }
    blob = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(blob.encode()).hexdigest()


@dataclass
class PinStore:
    path: Path | None = None
    pins: dict[str, dict[str, str]] = field(default_factory=dict)
    session: dict[str, dict[str, str]] = field(default_factory=dict)

    @classmethod
    def open(cls, path: str | Path | None) -> PinStore:
        store = cls(Path(path) if path else None)
        if store.path and store.path.exists():
            data = json.loads(store.path.read_text())
            store.pins = {s: dict(t) for s, t in data.get("servers", {}).items()}
        return store

    def check(self, server: str, tools: Sequence[Mapping[str, Any]]) -> list[Finding]:
        """Compare ``tools`` with the pin file and with earlier listings this session."""
        findings: list[Finding] = []
        current = {str(t.get("name")): definition_hash(t) for t in tools}
        pinned = self.pins.get(server)
        if pinned is not None:
            for name, h in current.items():
                if name not in pinned:
                    findings.append(
                        Finding.of("TW302", "tool is not in the pin file", server, name))
                elif pinned[name] != h:
                    findings.append(Finding.of(
                        "TW301", "definition differs from pinned hash", server, name,
                        evidence=f"pinned {pinned[name][:19]}…, now {h[:19]}…"))
        previous = self.session.get(server)
        if previous is not None:
            for name, h in current.items():
                if name in previous and previous[name] != h:
                    findings.append(Finding.of(
                        "TW303", "definition changed during the session", server, name,
                        evidence=f"was {previous[name][:19]}…, now {h[:19]}…"))
        self.session[server] = current
        return findings

    def pin_session(self) -> None:
        """Accept the definitions seen in this session as the new pins."""
        for server, tools in self.session.items():
            self.pins[server] = dict(tools)

    def save(self) -> None:
        if self.path is None:
            return
        self.path.write_text(
            json.dumps({"version": 1, "servers": self.pins}, indent=2, sort_keys=True) + "\n"
        )
