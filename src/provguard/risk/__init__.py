"""Severity-Gated Contextual Risk Scoring (SGCRS) package for ProvGuard Plane 4."""

from provguard.risk.cache import (
    FeatureCache,
    IncrementalTaintCache,
    compute_segment_content_key,
    get_default_feature_cache,
)
from provguard.risk.explain import assessment_to_dict, render_risk_explanation
from provguard.risk.policy import (
    DEFAULT_RISK_POLICY_PATH,
    LoadedRiskPolicy,
    RiskPolicyConfig,
    RiskThresholds,
    RiskWeights,
    default_uncalibrated_policy,
    load_risk_policy,
    write_signed_risk_policy,
)
from provguard.risk.scorer import (
    EfficiencyFlags,
    RiskScorer,
    pool_group_values,
    score_from_grouped_factors,
)
from provguard.risk.tiers import evaluate_hard_floors, select_tier
from provguard.risk.types import (
    FACTOR_GROUPS,
    CachedSegmentContentFeatures,
    FactorValue,
    GroupName,
    RiskAssessment,
    RiskTierName,
    SessionRiskContext,
)

__all__ = [
    "DEFAULT_RISK_POLICY_PATH",
    "FACTOR_GROUPS",
    "CachedSegmentContentFeatures",
    "EfficiencyFlags",
    "FactorValue",
    "FeatureCache",
    "GroupName",
    "IncrementalTaintCache",
    "LoadedRiskPolicy",
    "RiskAssessment",
    "RiskPolicyConfig",
    "RiskScorer",
    "RiskThresholds",
    "RiskTierName",
    "RiskWeights",
    "SessionRiskContext",
    "assessment_to_dict",
    "compute_segment_content_key",
    "default_uncalibrated_policy",
    "evaluate_hard_floors",
    "get_default_feature_cache",
    "load_risk_policy",
    "pool_group_values",
    "render_risk_explanation",
    "score_from_grouped_factors",
    "select_tier",
    "write_signed_risk_policy",
]
