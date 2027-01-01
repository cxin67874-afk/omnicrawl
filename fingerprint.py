#!/usr/bin/env python3
"""Content fingerprints: normalized SHA-256 and 64-bit SimHash near-duplicate index."""

from __future__ import annotations

import hashlib
import re
import unicodedata
from collections import Counter
from typing import Any

TOKEN_RE = re.compile(r"[A-Za-z0-9_]+|[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\u3040-\u30ff\uac00-\ud7af]+")
CJK_RANGE_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\u3040-\u30ff\uac00-\ud7af]")
WS_RE = re.compile(r"\s+")
MIN_SIMHASH_CHARS = 80
MAX_DEDUPE_LINK_DENSITY = 0.5


def normalize_text(text: str) -> str:
    """NFC + collapse all whitespace so formatting-only changes never look like edits."""
    return WS_RE.sub(" ", unicodedata.normalize("NFC", text or "")).strip()


def content_sha256(text: str) -> str:
    """Stable content hash used for change detection across runs."""
    return hashlib.sha256(normalize_text(text).encode("utf-8")).hexdigest()


def tokenize(text: str) -> list[str]:
    """Latin/number words plus CJK character bigrams (single chars for length 1)."""
    tokens: list[str] = []
    for match in TOKEN_RE.finditer(unicodedata.normalize("NFC", text or "").casefold()):
        run = match.group(0)
        if CJK_RANGE_RE.match(run):
            if len(run) == 1:
                tokens.append(run)
            else:
                tokens.extend(run[i:i + 2] for i in range(len(run) - 1))
        else:
            tokens.append(run)
    return tokens


def dedupe_eligible(
    text: str,
    *,
    meaningful_chars: int | None = None,
    link_density: float = 0.0,
    min_chars: int = MIN_SIMHASH_CHARS,
) -> bool:
    """Skip near-duplicate judgment for short snippets and link-heavy template shells."""
    meaningful = meaningful_chars if meaningful_chars is not None else len(re.findall(r"[^\W_]", text or ""))
    if meaningful < min_chars:
        return False
    return not (link_density and float(link_density) > MAX_DEDUPE_LINK_DENSITY)


def simhash64(text: str) -> int:
    """64-bit SimHash: similar documents yield small Hamming distance."""
    counts = Counter(tokenize(text))
    if not counts:
        return 0
    vector = [0] * 64
    for token, weight in counts.items():
        digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
        value = int.from_bytes(digest, "big")
        for bit in range(64):
            vector[bit] += weight if (value >> bit) & 1 else -weight
    result = 0
    for bit, score in enumerate(vector):
        if score > 0:
            result |= 1 << bit
    return result


def hamming_distance(left: int, right: int) -> int:
    return (int(left) ^ int(right)).bit_count()


class NearDuplicateIndex:
    """Banded SimHash index (8 bands x 8 bits) with exact Hamming verification.

    With threshold <= 7, pigeonhole principle guarantees any near-duplicate shares
    at least one identical band, so only bucket candidates need verification.
    """

    BANDS = 8
    BAND_BITS = 8
    BAND_MASK = (1 << BAND_BITS) - 1

    def __init__(self, threshold: int = 4):
        if not 0 <= threshold <= 64:
            raise ValueError("threshold must be within 0..64")
        self.threshold = threshold
        self.entries: list[dict[str, Any]] = []
        self._buckets: list[dict[int, list[int]]] = [{} for _ in range(self.BANDS)]

    def _band_value(self, simhash: int, band: int) -> int:
        return (simhash >> (band * self.BAND_BITS)) & self.BAND_MASK

    def find(self, simhash: int) -> dict[str, Any] | None:
        """Return the earliest indexed entry within threshold Hamming distance."""
        if not simhash:
            return None
        candidates: set[int] = set()
        if self.threshold <= self.BANDS - 1:
            for band in range(self.BANDS):
                candidates.update(self._buckets[band].get(self._band_value(simhash, band), ()))
        else:
            candidates.update(range(len(self.entries)))
        best_index: int | None = None
        for index in candidates:
            entry = self.entries[index]
            if hamming_distance(entry["simhash"], simhash) <= self.threshold and (
                best_index is None or index < best_index
            ):
                best_index = index
        return self.entries[best_index] if best_index is not None else None

    def add(self, url: str, simhash: int, **meta: Any) -> bool:
        """Index a document; returns False when it is a near-duplicate of an earlier one."""
        if not simhash:
            return True
        if self.find(simhash) is not None:
            return False
        index = len(self.entries)
        self.entries.append({"url": url, "simhash": simhash, **meta})
        for band in range(self.BANDS):
            self._buckets[band].setdefault(self._band_value(simhash, band), []).append(index)
        return True

    def __len__(self) -> int:
        return len(self.entries)
