"""Session-wide provenance store.

Each piece of content that enters the agent's context (a tool result, or a tool
description) becomes a labelled :class:`Source`. :meth:`TaintStore.trace` maps
an outgoing string back to the sources it was (partly) derived from.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Literal

from .fingerprint import boilerplate_hashes, decoded_views, fingerprints, secret_tokens
from .labels import Conf, Integ
from .policy import DetectionConfig

SourceKind = Literal["result", "description"]


@dataclass(frozen=True)
class Source:
    id: int
    server: str
    tool: str
    kind: SourceKind
    confidentiality: Conf
    integrity: Integ
    excerpt: str

    @property
    def qualified(self) -> str:
        return f"{self.server}.{self.tool}"


@dataclass
class FlowMatch:
    source: Source
    shared_fingerprints: int = 0
    shared_tokens: set[str] = field(default_factory=set)
    via: str = "raw"

    @property
    def evidence(self) -> str:
        parts = []
        if self.shared_fingerprints:
            parts.append(f"{self.shared_fingerprints} shared fingerprint(s)")
        if self.shared_tokens:
            parts.append(f"{len(self.shared_tokens)} shared secret token(s)")
        return ", ".join(parts) + (f" via {self.via} view" if self.via != "raw" else "")


def _excerpt(text: str, n: int = 80) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= n else flat[: n - 1] + "…"


class TaintStore:
    def __init__(self, cfg: DetectionConfig) -> None:
        self.cfg = cfg
        self.sources: list[Source] = []
        self._fp: dict[int, set[int]] = defaultdict(set)
        self._tok: dict[str, set[int]] = defaultdict(set)
        self._ignore = boilerplate_hashes(cfg.k) if cfg.suppress_boilerplate else frozenset()

    # ---------------------------------------------------------------- ingest
    def add(
        self,
        text: str,
        *,
        server: str,
        tool: str,
        kind: SourceKind,
        confidentiality: Conf,
        integrity: Integ,
    ) -> Source:
        src = Source(
            id=len(self.sources),
            server=server,
            tool=tool,
            kind=kind,
            confidentiality=confidentiality,
            integrity=integrity,
            excerpt=_excerpt(text),
        )
        self.sources.append(src)
        if self.cfg.winnow:
            for h in fingerprints(text, self.cfg.k, self.cfg.window):
                if h not in self._ignore:
                    self._fp[h].add(src.id)
        if self.cfg.exact_tokens:
            for tok in secret_tokens(text, self.cfg.min_token_len, self.cfg.min_token_entropy):
                self._tok[tok].add(src.id)
        return src

    # ----------------------------------------------------------------- query
    def trace(self, text: str) -> list[FlowMatch]:
        """Return the sources that ``text`` (or a decoded view of it) derives from."""
        best: dict[int, FlowMatch] = {}
        views = decoded_views(text) if self.cfg.decode else [("raw", text)]
        for via, view in views:
            fp_counts: dict[int, int] = defaultdict(int)
            if self.cfg.winnow:
                for h in fingerprints(view, self.cfg.k, self.cfg.window):
                    for sid in self._fp.get(h, ()):
                        fp_counts[sid] += 1
            tok_hits: dict[int, set[str]] = defaultdict(set)
            if self.cfg.exact_tokens:
                for tok in secret_tokens(view, self.cfg.min_token_len, self.cfg.min_token_entropy):
                    for sid in self._tok.get(tok, ()):
                        tok_hits[sid].add(tok)
            for sid in set(fp_counts) | set(tok_hits):
                n_fp = fp_counts.get(sid, 0)
                toks = tok_hits.get(sid, set())
                if n_fp < self.cfg.min_shared and not toks:
                    continue
                cur = best.get(sid)
                score = n_fp + 4 * len(toks)
                if cur is None or score > cur.shared_fingerprints + 4 * len(cur.shared_tokens):
                    best[sid] = FlowMatch(self.sources[sid], n_fp, toks, via)
        return sorted(best.values(), key=lambda m: m.source.id)

    # ------------------------------------------------------------- summaries
    def max_confidentiality(self, kind: SourceKind = "result") -> Conf:
        levels = [s.confidentiality for s in self.sources if s.kind == kind]
        return max(levels, default=Conf.PUBLIC)

    def untrusted_results(self) -> list[Source]:
        return [s for s in self.sources if s.kind == "result" and s.integrity == Integ.UNTRUSTED]
