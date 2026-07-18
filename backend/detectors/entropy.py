"""Stage 3 — Entropy: catches high-randomness strings with no known pattern.

Per Intro.md stage 3: generated passwords, tokens, keys. A weak/low-entropy
value like `abc123` will NOT trigger here on its own — that's caught by
regex (key name) or LLM (context) instead. Don't rely on entropy alone.
"""
import math
import re
from dataclasses import dataclass

# Candidate tokens: alnum/underscore/dash runs of reasonable secret length,
# skipping pure-digit runs (those are handled by regex: phone/account/tax id)
# and pure-alpha words (those are NER's job).
_CANDIDATE = re.compile(r"[A-Za-z0-9_\-]{12,}")

ENTROPY_THRESHOLD = 3.5  # bits/char — empirical cutoff for random-looking tokens
MIN_LENGTH = 12


@dataclass
class Match:
    text: str
    start: int
    end: int
    category: str = "API_KEY"
    stage: str = "entropy"
    confidence: float = 0.7


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _looks_structured(token: str) -> bool:
    """Pure digits or pure letters aren't 'unfamiliar shape' — skip, other stages own these."""
    return token.isdigit() or token.isalpha()


def detect(text: str) -> list[Match]:
    matches: list[Match] = []
    for m in _CANDIDATE.finditer(text):
        token = m.group(0)
        if len(token) < MIN_LENGTH or _looks_structured(token):
            continue
        score = shannon_entropy(token)
        if score >= ENTROPY_THRESHOLD:
            matches.append(Match(text=token, start=m.start(), end=m.end(), confidence=min(0.95, score / 5)))
    return matches
