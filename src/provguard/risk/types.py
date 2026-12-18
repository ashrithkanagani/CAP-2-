"""Core immutable data types for Severity-Gated Contextual Risk Scoring (SGCRS)."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

RiskTierName = Literal["T0", "T1", "T2", "T3"]
GroupName = Literal["A", "I", "X", "C"]

FACTOR_GROUPS: tuple[GroupName, ...] = ("A", "I", "X", "C")


def clamp01(val: float) -> float:
    """Clamp a finite float into [0.0, 1.0]; fail closed to 1.0 on NaN/Inf."""
    if not math.isfinite(val):
        return 1.0
    if val < 0.0:
        return 0.0
    if val > 1.0:
        return 1.0
    return float(val)


@dataclass(frozen=True)
class FactorValue:
    """Single bounded risk factor in [0, 1] with small JSON-serializable evidence."""

    name: str
    value: float
    evidence: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("FactorValue.name must be non-empty")
        object.__setattr__(self, "value", clamp01(float(self.value)))


@dataclass(frozen=True)
class RiskAssessment:
    """Deterministic SGCRS output attached to PolicyEvaluationContext and audit events."""

    score: float
    tier: RiskTierName
    hard_floor_triggered: tuple[str, ...]
    factors: tuple[FactorValue, ...]
    group_scores: Mapping[str, float]
    policy_sha256: str
    latency_us: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "score", clamp01(float(self.score)))
        if self.latency_us < 0:
            raise ValueError("latency_us must be non-negative")


@dataclass(frozen=True)
class CachedSegmentContentFeatures:
    """Content-signal features computed once per segment at ingest and cached by hash."""

    content_hash: str
    imperative_density: float
    addressee_shift: float
    instruction_data_mismatch: float
    obfuscation_score: float
    cross_segment_agreement: float
    extracted_tokens: frozenset[str]
    evidence: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class SessionRiskContext:
    """Per-session context inputs tracked across consecutive tool calls (Group C)."""

    trusted_user_request: str = ""
    plan_tool_signatures: Sequence[tuple[str, frozenset[str]]] = ()
    prior_scores: Sequence[float] = ()
    recent_conflict_observed: bool = False
    seen_destinations: frozenset[str] = frozenset()
    decay_factor: float = 0.7

    def decayed_prior_max(self) -> float:
        """Compute exponentially decayed running max over prior call scores in [0, 1]."""
        running = 0.0
        for s in self.prior_scores:
            running = max(running * self.decay_factor, clamp01(float(s)))
        return clamp01(running)
