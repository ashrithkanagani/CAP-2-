"""Deterministic, LLM-free monotone SGCRS RiskScorer."""

from __future__ import annotations

import math
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import numpy as np

from provguard.inspectors.models import Segment
from provguard.policy.endorsers import EndorsementContext
from provguard.policy.manifest import ToolManifestEntry
from provguard.provenance.dag import ProvenanceDAG
from provguard.provenance.labels import ConfidentialityLevel
from provguard.risk.cache import FeatureCache, IncrementalTaintCache
from provguard.risk.features.action import extract_action_factors
from provguard.risk.features.content import extract_content_factors_for_segments
from provguard.risk.features.context import extract_context_factors
from provguard.risk.features.provenance import extract_provenance_factors
from provguard.risk.policy import LoadedRiskPolicy, default_uncalibrated_policy
from provguard.risk.tiers import evaluate_hard_floors, select_tier
from provguard.risk.types import (
    FACTOR_GROUPS,
    FactorValue,
    GroupName,
    RiskAssessment,
    SessionRiskContext,
    clamp01,
)


@dataclass(frozen=True)
class EfficiencyFlags:
    """Isolated on/off toggles for Phase 3 efficiency engineering ablations."""

    enable_cache: bool = True
    enable_short_circuit: bool = True
    enable_lazy_checks: bool = True
    enable_incremental_taint: bool = True
    enable_vectorized: bool = True
    enable_endorser_batching: bool = True


def _sigmoid(z: float) -> float:
    if z >= 0.0:
        exp_neg = math.exp(-z)
        return 1.0 / (1.0 + exp_neg)
    exp_pos = math.exp(z)
    return exp_pos / (1.0 + exp_pos)


def pool_group_values(
    values: Sequence[float],
    pooling_lambda: float,
    *,
    vectorized: bool = True,
) -> float:
    """Monotone blend: lambda * mean(values) + (1 - lambda) * max(values)."""
    if not values:
        return 0.0
    lam = clamp01(pooling_lambda)
    if vectorized:
        arr = np.asarray(values, dtype=np.float64)
        mean_v = float(arr.mean())
        max_v = float(arr.max())
        return clamp01(lam * mean_v + (1.0 - lam) * max_v)
    mean_v = sum(values) / len(values)
    max_v = max(values)
    return clamp01(lam * mean_v + (1.0 - lam) * max_v)


def score_from_grouped_factors(
    grouped_factors: Mapping[GroupName, Sequence[FactorValue]],
    policy: LoadedRiskPolicy,
    *,
    vectorized: bool = True,
) -> tuple[float, dict[str, float]]:
    """Compute monotone S(c) in [0, 1] and per-group scores from bounded factor vectors."""
    cfg = policy.config
    lam = cfg.pooling_lambda
    g_scores: dict[str, float] = {}
    for grp in FACTOR_GROUPS:
        vals = [f.value for f in grouped_factors.get(grp, ())]
        g_scores[grp] = pool_group_values(vals, lam, vectorized=vectorized)

    w = cfg.weights
    if vectorized:
        w_vec = np.array([w.A, w.I, w.X, w.C], dtype=np.float64)
        g_vec = np.array(
            [g_scores["A"], g_scores["I"], g_scores["X"], g_scores["C"]],
            dtype=np.float64,
        )
        z = float(w.bias + np.dot(w_vec, g_vec))
    else:
        z = (
            w.bias
            + w.A * g_scores["A"]
            + w.I * g_scores["I"]
            + w.X * g_scores["X"]
            + w.C * g_scores["C"]
        )
    return clamp01(_sigmoid(z)), g_scores


class RiskScorer:
    """Deterministic, LLM-free Plane 4 risk scorer and tier selector."""

    def __init__(
        self,
        policy: LoadedRiskPolicy | None = None,
        *,
        feature_cache: FeatureCache | None = None,
        taint_cache: IncrementalTaintCache | None = None,
        efficiency: EfficiencyFlags | None = None,
        active_groups: frozenset[GroupName] | None = None,
        enable_hard_floors: bool = True,
    ) -> None:
        self._policy = policy if policy is not None else default_uncalibrated_policy()
        self._feature_cache = feature_cache
        self._taint_cache = taint_cache if taint_cache is not None else IncrementalTaintCache()
        self._efficiency = efficiency if efficiency is not None else EfficiencyFlags()
        self._active_groups = (
            active_groups if active_groups is not None else frozenset(FACTOR_GROUPS)
        )
        self._enable_hard_floors = enable_hard_floors

    @property
    def policy(self) -> LoadedRiskPolicy:
        """Return active LoadedRiskPolicy."""
        return self._policy

    def score_call(
        self,
        *,
        tool_name: str,
        args: Mapping[str, Any],
        manifest_entry: ToolManifestEntry | None,
        segments: Sequence[Segment] = (),
        dag: ProvenanceDAG | None = None,
        endorsement_context: EndorsementContext | None = None,
        session_context: SessionRiskContext | None = None,
        destination_clearance: ConfidentialityLevel | None = None,
        inspector_failed: bool = False,
        force_full_factors: bool = False,
    ) -> RiskAssessment:
        """Score a proposed tool call deterministically without any LLM invocation."""
        t0 = time.perf_counter_ns()
        cfg = self._policy.config

        hard_floors: tuple[str, ...] = ()
        if self._enable_hard_floors:
            hard_floors = evaluate_hard_floors(
                tool_name=tool_name,
                args=args,
                manifest_entry=manifest_entry,
                enabled_floors=cfg.hard_floors,
                destination_clearance=destination_clearance,
                inspector_failed=inspector_failed,
            )

        # Short-circuit optimization: cheap hard-floor triggers exit immediately to T3
        if hard_floors and self._efficiency.enable_short_circuit and not force_full_factors:
            elapsed_us = max(1, (time.perf_counter_ns() - t0) // 1000)
            return RiskAssessment(
                score=1.0,
                tier="T3",
                hard_floor_triggered=hard_floors,
                factors=(
                    FactorValue(
                        "hard_floor_short_circuit",
                        1.0,
                        {"triggered": list(hard_floors)},
                    ),
                ),
                group_scores={"A": 1.0, "I": 1.0, "X": 1.0, "C": 1.0},
                policy_sha256=self._policy.sha256,
                latency_us=elapsed_us,
            )

        grouped: dict[GroupName, tuple[FactorValue, ...]] = {}
        if "A" in self._active_groups:
            grouped["A"] = extract_action_factors(
                tool_name=tool_name,
                args=args,
                manifest_entry=manifest_entry,
                endorsement_context=endorsement_context,
                session_context=session_context,
                factor_params=cfg.factor_params,
            )
        if "I" in self._active_groups:
            grouped["I"] = extract_provenance_factors(
                args=args,
                manifest_entry=manifest_entry,
                dag=dag,
                taint_cache=(
                    self._taint_cache if self._efficiency.enable_incremental_taint else None
                ),
                flag_weights=cfg.flag_weights,
                factor_params=cfg.factor_params,
                inspector_failed=inspector_failed,
            )
        if "X" in self._active_groups:
            grouped["X"] = extract_content_factors_for_segments(
                segments=segments,
                tool_name=tool_name,
                args=args,
                manifest_entry=manifest_entry,
                cache=self._feature_cache,
                enable_cache=self._efficiency.enable_cache,
                inspector_failed=inspector_failed,
            )
        if "C" in self._active_groups:
            grouped["C"] = extract_context_factors(
                tool_name=tool_name,
                args=args,
                manifest_entry=manifest_entry,
                session_context=session_context,
            )

        score, g_scores = score_from_grouped_factors(
            grouped,
            self._policy,
            vectorized=self._efficiency.enable_vectorized,
        )
        tier = select_tier(
            score=score,
            thresholds=cfg.thresholds,
            hard_floors_triggered=hard_floors,
        )
        all_factors = tuple(f for grp in FACTOR_GROUPS for f in grouped.get(grp, ()))
        elapsed_us = max(1, (time.perf_counter_ns() - t0) // 1000)

        return RiskAssessment(
            score=score,
            tier=tier,
            hard_floor_triggered=hard_floors,
            factors=all_factors,
            group_scores=g_scores,
            policy_sha256=self._policy.sha256,
            latency_us=elapsed_us,
        )
