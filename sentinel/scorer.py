"""Entropy & Exploitability Scorer.

Computes Shannon entropy and combines it with secret pattern type
(AWS key, JWT secret, private key, DB URI, generic high-entropy)
into a 0-100 risk score and severity tier (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Literal

SeverityTier = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]

PATTERN_BASE_SCORES: dict[str, int] = {
    "Private Key": 90,
    "AWS Access Key": 85,
    "JSON Web Token": 75,
    "Basic Auth Credentials": 75,
    "Slack Token": 75,
    "GitHub Token": 85,
    "Stripe Access Key": 85,
    "Base64 High Entropy String": 45,
    "Hex High Entropy String": 40,
    "Secret Keyword": 50,
}


@dataclass(frozen=True)
class ScoreResult:
    """Risk score and severity tier for a secret finding."""

    entropy: float
    risk_score: int
    severity: SeverityTier


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy (bits per character) of a string."""
    if not data:
        return 0.0
    length = len(data)
    counts: dict[str, int] = {}
    for ch in data:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)


def score_finding(
    secret_type: str,
    secret_value: str = "",
    is_false_positive_likely: bool = False,
) -> ScoreResult:
    """Compute a 0-100 risk score and severity tier."""
    entropy = shannon_entropy(secret_value)
    base = PATTERN_BASE_SCORES.get(secret_type, 50)

    # Entropy bonus up to +15
    entropy_bonus = min(15, int(entropy * 3.0)) if secret_value else 5
    raw_score = min(100, base + entropy_bonus)

    if is_false_positive_likely:
        raw_score = max(5, int(raw_score * 0.35))

    if raw_score >= 85:
        severity: SeverityTier = "CRITICAL"
    elif raw_score >= 65:
        severity = "HIGH"
    elif raw_score >= 40:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return ScoreResult(entropy=entropy, risk_score=raw_score, severity=severity)
