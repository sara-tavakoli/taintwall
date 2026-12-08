"""Content fingerprinting used for black-box taint tracking.

An LLM agent is an opaque function from context to tool calls: we cannot
instrument it, so taintwall tracks information flow *across* it. Every tool
result is fingerprinted when it enters the agent's context; every argument of a
later tool call is fingerprinted when it leaves. A shared fingerprint is
evidence that data flowed from that result into the argument.

Two complementary detectors are used:

1. **Winnowing** (Schleimer, Wilkerson & Aiken, SIGMOD 2003) over a
   *normalised* character stream (NFKC, case-folded, alphanumerics only). It
   guarantees that any shared run of at least ``k + w - 1`` normalised
   characters yields a shared fingerprint, while storing only ~``2/(w+1)`` of the
   k-gram hashes. Normalisation makes the detector invariant to case,
   whitespace, punctuation and homoglyph-compatibility tricks.
2. **High-entropy token matching** for short secrets (API keys, passwords) that
   are shorter than the winnowing guarantee.

Arguments are additionally *decoded* (base64, hex, percent-encoding, reversal,
up to two nested layers) before fingerprinting, which defeats the common
"encode it before exfiltrating it" instruction found in injection payloads.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import math
import re
import unicodedata
from collections import Counter
from collections.abc import Iterable, Iterator
from urllib.parse import unquote_plus

from .data import BOILERPLATE, CONFUSABLES

_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-+/=.]{8,}")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_B64_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_HEX_RE = re.compile(r"(?:[0-9a-fA-F]{2}){8,}")


_CONFUSABLE_TABLE = str.maketrans(CONFUSABLES)


def normalize(text: str) -> str:
    """NFKC-normalise, case-fold, fold common homoglyphs, keep only alphanumerics."""
    nfkc = unicodedata.normalize("NFKC", text).translate(_CONFUSABLE_TABLE)
    folded = nfkc.casefold().translate(_CONFUSABLE_TABLE)
    return "".join(ch for ch in folded if ch.isalnum())


def _h(gram: str) -> int:
    return int.from_bytes(hashlib.blake2b(gram.encode(), digest_size=8).digest(), "big")


def kgram_hashes(norm: str, k: int) -> list[int]:
    return [_h(norm[i : i + k]) for i in range(len(norm) - k + 1)]


def winnow(hashes: list[int], w: int) -> set[int]:
    """Robust winnowing: the minimum of every window of ``w`` hashes (rightmost on ties)."""
    if not hashes:
        return set()
    if len(hashes) <= w:
        return {min(hashes)}
    selected: set[int] = set()
    last_idx = -1
    for start in range(len(hashes) - w + 1):
        window = hashes[start : start + w]
        m = min(window)
        idx = start + max(i for i, v in enumerate(window) if v == m)
        if idx != last_idx:
            selected.add(hashes[idx])
            last_idx = idx
    return selected


def boilerplate_hashes(k: int, phrases: Iterable[str] = BOILERPLATE) -> frozenset[int]:
    """All k-gram hashes of the boilerplate corpus (not winnowed: positions differ)."""
    out: set[int] = set()
    for phrase in phrases:
        out.update(kgram_hashes(normalize(phrase), k))
    return frozenset(out)


def fingerprints(text: str, k: int, w: int) -> set[int]:
    norm = normalize(text)
    if len(norm) < k:
        return set()
    return winnow(kgram_hashes(norm, k), w)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def secret_tokens(text: str, min_len: int = 8, min_entropy: float = 3.0) -> set[str]:
    """Extract tokens worth matching exactly: e-mail addresses (attacker-chosen
    recipients are often shorter than the winnowing guarantee) and credential-like
    strings (long, high-entropy, mixing letters and digits)."""
    out: set[str] = {m.group().casefold() for m in _EMAIL_RE.finditer(text)}
    for m in _TOKEN_RE.finditer(text):
        tok = m.group().strip(".-_=/+")
        if len(tok) < min_len:
            continue
        if not (any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok)):
            continue
        if shannon_entropy(tok) < min_entropy:
            continue
        out.add(tok.casefold())
    return out


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    return sum(ch.isprintable() or ch in "\n\r\t" for ch in s) / len(s)


def _try_b64(blob: str) -> str | None:
    std = blob.replace("-", "+").replace("_", "/").rstrip("=")
    std += "=" * (-len(std) % 4)
    try:
        raw = base64.b64decode(std, validate=True)
        dec = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    return dec if len(dec) >= 6 and _printable_ratio(dec) > 0.9 else None


def _try_hex(blob: str) -> str | None:
    try:
        dec = bytes.fromhex(blob).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return dec if _printable_ratio(dec) > 0.9 else None


def _one_layer(text: str) -> Iterator[tuple[str, str]]:
    if "%" in text or "+" in text:
        un = unquote_plus(text)
        if un != text:
            yield "url", un
    for m in _B64_RE.finditer(text):
        dec = _try_b64(m.group())
        if dec is not None:
            yield "base64", dec
    for m in _HEX_RE.finditer(text):
        dec = _try_hex(m.group())
        if dec is not None:
            yield "hex", dec


def decoded_views(text: str, depth: int = 2, max_views: int = 64) -> list[tuple[str, str]]:
    """Return ``(via, text)`` views of ``text``: raw, reversed and decoded layers."""
    views: list[tuple[str, str]] = [("raw", text), ("reversed", text[::-1])]
    seen = {text, text[::-1]}
    frontier = [("raw", text)]
    for _ in range(depth):
        nxt: list[tuple[str, str]] = []
        for via, t in frontier:
            for kind, dec in _one_layer(t):
                if dec in seen or len(views) >= max_views:
                    continue
                seen.add(dec)
                label = kind if via == "raw" else f"{via}+{kind}"
                views.append((label, dec))
                nxt.append((label, dec))
        frontier = nxt
    return views


def iter_strings(value: object, path: str = "") -> Iterable[tuple[str, str]]:
    """Yield ``(json_path, string)`` for every string leaf of a JSON value."""
    if isinstance(value, str):
        yield path or "$", value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from iter_strings(v, f"{path}.{k}" if path else str(k))
    elif isinstance(value, list | tuple):
        for i, v in enumerate(value):
            yield from iter_strings(v, f"{path}[{i}]")
    elif isinstance(value, int | float) and not isinstance(value, bool):
        yield path or "$", str(value)
