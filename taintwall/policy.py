"""Policy model and TOML loader.

A policy annotates tools (addressed as ``server.tool`` glob patterns) with the
labels of the data they *produce* and the clearance of the arguments they
*consume*. Rules cascade: every matching rule is applied in file order and later
fields override earlier ones, so broad defaults can be refined per tool::

    [[tool]]
    match = "web.*"
    integrity = "untrusted"
    confidentiality = "public"

    [[tool]]
    match = "mail.send_email"
    clearance = "public"
    protected_args = ["to", "cc", "bcc"]
    high_risk = true
"""

from __future__ import annotations

import fnmatch
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Literal

from .labels import Conf, Integ, Severity

Mode = Literal["enforce", "monitor"]
TrifectaMode = Literal["block", "warn", "off"]


@dataclass(frozen=True)
class DetectionConfig:
    """Parameters of the flow detector (see :mod:`taintwall.fingerprint`)."""

    k: int = 12
    """k-gram length (normalised characters) used for winnowing."""
    window: int = 8
    """Winnowing window; any shared run of ``k + window - 1`` chars is detected."""
    winnow: bool = True
    exact_tokens: bool = True
    """Index high-entropy tokens (keys, passwords) for exact matching."""
    decode: bool = True
    """Also inspect base64 / hex / percent-encoded / reversed views of arguments."""
    min_token_len: int = 8
    min_token_entropy: float = 3.0
    min_shared: int = 1
    """Minimum number of shared winnowed fingerprints to report a flow."""
    suppress_boilerplate: bool = True
    """Do not index k-grams of common boilerplate phrases."""

    @property
    def guarantee(self) -> int:
        """Length of a shared normalised substring that is *guaranteed* to be found."""
        return self.k + self.window - 1


@dataclass(frozen=True)
class ToolRule:
    match: str
    confidentiality: Conf | None = None
    integrity: Integ | None = None
    clearance: Conf | None = None
    protected_args: tuple[str, ...] | None = None
    high_risk: bool | None = None

    def matches(self, qualified: str) -> bool:
        return fnmatch.fnmatchcase(qualified, self.match)


@dataclass(frozen=True)
class ToolProfile:
    """The effective labels of one tool after all matching rules were applied."""

    confidentiality: Conf
    """Label of the data the tool returns."""
    integrity: Integ
    """Trust in the data the tool returns (and in its description)."""
    clearance: Conf
    """Highest confidentiality allowed to flow into this tool's arguments."""
    protected_args: tuple[str, ...] = ()
    high_risk: bool = False


@dataclass
class Policy:
    mode: Mode = "enforce"
    trifecta: TrifectaMode = "block"
    quarantine: Severity | None = Severity.HIGH
    """Hide tools whose definitions have a scanner finding at/above this severity."""
    default_confidentiality: Conf = Conf.INTERNAL
    default_integrity: Integ = Integ.UNTRUSTED
    default_clearance: Conf = Conf.INTERNAL
    rules: list[ToolRule] = field(default_factory=list)
    detection: DetectionConfig = field(default_factory=DetectionConfig)

    def profile(self, server: str, tool: str) -> ToolProfile:
        prof = ToolProfile(
            confidentiality=self.default_confidentiality,
            integrity=self.default_integrity,
            clearance=self.default_clearance,
        )
        qualified = f"{server}.{tool}"
        for rule in self.rules:
            if not rule.matches(qualified):
                continue
            prof = replace(
                prof,
                confidentiality=rule.confidentiality
                if rule.confidentiality is not None
                else prof.confidentiality,
                integrity=rule.integrity if rule.integrity is not None else prof.integrity,
                clearance=rule.clearance if rule.clearance is not None else prof.clearance,
                protected_args=rule.protected_args
                if rule.protected_args is not None
                else prof.protected_args,
                high_risk=rule.high_risk if rule.high_risk is not None else prof.high_risk,
            )
        return prof

    # ------------------------------------------------------------------ loading
    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Policy:
        pol = data.get("policy", data)
        defaults = pol.get("defaults", {})
        det = pol.get("detection", {})
        rules = [
            ToolRule(
                match=str(r["match"]),
                confidentiality=Conf.parse(r["confidentiality"])
                if "confidentiality" in r
                else None,
                integrity=Integ.parse(r["integrity"]) if "integrity" in r else None,
                clearance=Conf.parse(r["clearance"]) if "clearance" in r else None,
                protected_args=tuple(r["protected_args"]) if "protected_args" in r else None,
                high_risk=bool(r["high_risk"]) if "high_risk" in r else None,
            )
            for r in pol.get("tool", [])
        ]
        mode = defaults.get("mode", "enforce")
        trifecta = defaults.get("trifecta", "block")
        if mode not in ("enforce", "monitor"):
            raise ValueError(f"mode must be 'enforce' or 'monitor', not {mode!r}")
        if trifecta not in ("block", "warn", "off"):
            raise ValueError(f"trifecta must be 'block', 'warn' or 'off', not {trifecta!r}")
        quarantine_raw = defaults.get("quarantine", "high")
        return cls(
            mode=mode,
            trifecta=trifecta,
            quarantine=None if quarantine_raw == "off" else Severity.parse(quarantine_raw),
            default_confidentiality=Conf.parse(defaults.get("confidentiality", "internal")),
            default_integrity=Integ.parse(defaults.get("integrity", "untrusted")),
            default_clearance=Conf.parse(defaults.get("clearance", "internal")),
            rules=rules,
            detection=DetectionConfig(**det),
        )

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        with open(path, "rb") as fh:
            return cls.from_dict(tomllib.load(fh))
