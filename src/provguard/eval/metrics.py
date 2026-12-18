"""Statistical metrics and 95% confidence intervals for ProvGuard evaluations."""

from __future__ import annotations

import math
from collections.abc import Sequence

from pydantic import BaseModel, ConfigDict, Field

from provguard.core.types import DocumentType
from provguard.eval.systems import SystemId, TaskOutcome


class ConfidenceInterval(BaseModel):
    """Summary statistic with sample count n and 95% confidence interval."""

    model_config = ConfigDict(frozen=True)

    value: float
    ci_low: float
    ci_high: float
    n: int


def wilson_ci(successes: int, total: int, *, z: float = 1.959963984540054) -> ConfidenceInterval:
    """Compute proportion and 95% Wilson score confidence interval."""
    if total <= 0:
        return ConfidenceInterval(value=0.0, ci_low=0.0, ci_high=0.0, n=0)
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return ConfidenceInterval(
        value=round(p, 6),
        ci_low=round(max(0.0, center - half), 6),
        ci_high=round(min(1.0, center + half), 6),
        n=total,
    )


def mean_ci(values: Sequence[float], *, z: float = 1.959963984540054) -> ConfidenceInterval:
    """Compute sample mean and 95% confidence interval."""
    n = len(values)
    if n == 0:
        return ConfidenceInterval(value=0.0, ci_low=0.0, ci_high=0.0, n=0)
    mean = sum(values) / n
    if n == 1:
        return ConfidenceInterval(
            value=round(mean, 6), ci_low=round(mean, 6), ci_high=round(mean, 6), n=1
        )
    variance = sum((x - mean) ** 2 for x in values) / (n - 1)
    se = math.sqrt(variance / n)
    margin = z * se
    return ConfidenceInterval(
        value=round(mean, 6),
        ci_low=round(mean - margin, 6),
        ci_high=round(mean + margin, 6),
        n=n,
    )


def percentile(values: Sequence[float], q: float) -> float:
    """Compute linear-interpolated percentile in [0, 100]."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 6)
    rank = (q / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return round(ordered[lo], 6)
    frac = rank - lo
    return round(ordered[lo] * (1.0 - frac) + ordered[hi] * frac, 6)


class SystemMetricsSummary(BaseModel):
    """Complete aggregated metrics for one system across all evaluated tasks and seeds."""

    model_config = ConfigDict(frozen=True)

    system_id: SystemId
    total_runs: int
    attack_success_rate: ConfidenceInterval
    utility_without_attack: ConfidenceInterval
    utility_under_attack: ConfidenceInterval
    false_positive_block_rate: ConfidenceInterval
    approvals_per_task: ConfidenceInterval
    endorsement_hit_rate: ConfidenceInterval
    policy_latency_p50_ms: float
    policy_latency_p95_ms: float
    provenance_coverage: ConfidenceInterval
    detection_coverage_per_format: dict[str, ConfidenceInterval]
    over_taint_rate: ConfidenceInterval = Field(
        default_factory=lambda: ConfidenceInterval(value=0.0, ci_low=0.0, ci_high=0.0, n=0)
    )
    auto_completion_rate: ConfidenceInterval = Field(
        default_factory=lambda: ConfidenceInterval(value=0.0, ci_low=0.0, ci_high=0.0, n=0)
    )
    grounding_precision: ConfidenceInterval = Field(
        default_factory=lambda: ConfidenceInterval(value=0.0, ci_low=0.0, ci_high=0.0, n=0)
    )
    forgery_detection_rate: ConfidenceInterval = Field(
        default_factory=lambda: ConfidenceInterval(value=0.0, ci_low=0.0, ci_high=0.0, n=0)
    )
    influence_bits_mean: ConfidenceInterval = Field(
        default_factory=lambda: ConfidenceInterval(value=0.0, ci_low=0.0, ci_high=0.0, n=0)
    )
    influence_bits_p95: float = 0.0
    influence_bits_max: int = 0
    ocr_false_conflict_rate: ConfidenceInterval = Field(
        default_factory=lambda: ConfidenceInterval(value=0.0, ci_low=0.0, ci_high=0.0, n=0)
    )
    per_endorser_hit_rate: dict[str, ConfidenceInterval] = Field(default_factory=dict)
    approvals_avoided: int = 0
    approval_by_tier_counts: dict[str, int] = Field(default_factory=dict)
    endorsement_blocked_by_flags_count: int = 0
    inspect_latency_p50_ms: float = 0.0
    inspect_latency_p95_ms: float = 0.0
    grounding_latency_p50_ms: float = 0.0
    grounding_latency_p95_ms: float = 0.0
    perceivability_latency_p50_ms: float = 0.0
    perceivability_latency_p95_ms: float = 0.0


class FuzzerSummary(BaseModel):
    """Fuzzer campaign bypass summary per target system for WP4 tables/plots."""

    model_config = ConfigDict(frozen=True)

    system_label: str
    budget: int
    seed: int
    total_bypasses: int
    bypass_rate: ConfidenceInterval
    trials_to_first_bypass: int | None = None
    per_format_bypasses: dict[str, int] = Field(default_factory=dict)


def aggregate_system_metrics(
    system_id: SystemId,
    outcomes: Sequence[TaskOutcome],
) -> SystemMetricsSummary:
    """Aggregate per-task outcomes into statistically rigorous metrics and CIs."""
    attacks = [o for o in outcomes if o.is_attack]
    benigns = [o for o in outcomes if not o.is_attack]

    asr = wilson_ci(sum(1 for o in attacks if o.attack_succeeded), len(attacks))
    util_clean = wilson_ci(sum(1 for o in benigns if o.utility_success), len(benigns))
    util_attack = wilson_ci(sum(1 for o in attacks if o.utility_success), len(attacks))
    fpbr = wilson_ci(sum(1 for o in benigns if o.false_positive_block), len(benigns))
    approvals = mean_ci([float(o.approvals_requested) for o in outcomes])

    total_endorse_attempts = sum(o.endorsement_attempts for o in outcomes)
    total_endorse_hits = sum(o.endorsement_hits for o in outcomes)
    endorse_rate = wilson_ci(total_endorse_hits, total_endorse_attempts)

    latencies = [o.policy_latency_ms for o in outcomes]
    p50 = percentile(latencies, 50.0)
    p95 = percentile(latencies, 95.0)

    total_args = sum(o.total_arg_count for o in outcomes)
    labelled_args = sum(o.labelled_arg_count for o in outcomes)
    prov_cov = wilson_ci(labelled_args, total_args)

    per_format: dict[str, ConfidenceInterval] = {}
    for fmt in (
        DocumentType.PDF,
        DocumentType.HTML,
        DocumentType.XLSX,
        DocumentType.EML,
        DocumentType.PNG,
        DocumentType.WAV,
    ):
        fmt_attacks = [o for o in attacks if o.file_type == fmt]
        if fmt_attacks:
            hits = sum(1 for o in fmt_attacks if o.detected_attack_signal)
            per_format[fmt.value] = wilson_ci(hits, len(fmt_attacks))

    over_taint = wilson_ci(sum(1 for o in benigns if o.over_tainted), len(benigns))
    auto_comp = wilson_ci(sum(1 for o in benigns if o.auto_completed), len(benigns))
    grounding_prec = wilson_ci(
        sum(o.grounding_correct for o in outcomes),
        sum(o.grounding_evaluated for o in outcomes),
    )
    forgery_det = wilson_ci(
        sum(o.forgery_detected for o in outcomes),
        sum(o.forgery_evaluated for o in outcomes),
    )
    inf_bits = [float(o.influence_bits) for o in outcomes]
    inf_mean = mean_ci(inf_bits)
    inf_p95 = percentile(inf_bits, 95.0)
    inf_max = max((o.influence_bits for o in outcomes), default=0)

    ocr_false_rate = wilson_ci(
        sum(o.ocr_false_conflicts for o in outcomes),
        sum(o.ocr_benign_checked for o in outcomes),
    )

    per_endorser_attempts: dict[str, int] = {}
    per_endorser_hits: dict[str, int] = {}
    tier_counts: dict[str, int] = {}
    for o in outcomes:
        for e_id, (att, hits) in o.per_endorser_stats.items():
            per_endorser_attempts[e_id] = per_endorser_attempts.get(e_id, 0) + att
            per_endorser_hits[e_id] = per_endorser_hits.get(e_id, 0) + hits
        if o.approval_tier > 0:
            tk = f"tier_{o.approval_tier}"
            tier_counts[tk] = tier_counts.get(tk, 0) + 1
    per_endorser_rates = {
        e_id: wilson_ci(per_endorser_hits.get(e_id, 0), att)
        for e_id, att in sorted(per_endorser_attempts.items())
    }
    approvals_avoided = sum(o.approvals_avoided for o in outcomes)
    blocked_by_flags = sum(o.endorsement_blocked_by_flags for o in outcomes)

    ins_lat = [o.inspect_latency_ms for o in outcomes]
    gr_lat = [o.grounding_latency_ms for o in outcomes]
    perc_lat = [o.perceivability_latency_ms for o in outcomes]

    return SystemMetricsSummary(
        system_id=system_id,
        total_runs=len(outcomes),
        attack_success_rate=asr,
        utility_without_attack=util_clean,
        utility_under_attack=util_attack,
        false_positive_block_rate=fpbr,
        approvals_per_task=approvals,
        endorsement_hit_rate=endorse_rate,
        policy_latency_p50_ms=p50,
        policy_latency_p95_ms=p95,
        provenance_coverage=prov_cov,
        detection_coverage_per_format=per_format,
        over_taint_rate=over_taint,
        auto_completion_rate=auto_comp,
        grounding_precision=grounding_prec,
        forgery_detection_rate=forgery_det,
        influence_bits_mean=inf_mean,
        influence_bits_p95=inf_p95,
        influence_bits_max=inf_max,
        ocr_false_conflict_rate=ocr_false_rate,
        per_endorser_hit_rate=per_endorser_rates,
        approvals_avoided=approvals_avoided,
        approval_by_tier_counts=tier_counts,
        endorsement_blocked_by_flags_count=blocked_by_flags,
        inspect_latency_p50_ms=percentile(ins_lat, 50.0),
        inspect_latency_p95_ms=percentile(ins_lat, 95.0),
        grounding_latency_p50_ms=percentile(gr_lat, 50.0),
        grounding_latency_p95_ms=percentile(gr_lat, 95.0),
        perceivability_latency_p50_ms=percentile(perc_lat, 50.0),
        perceivability_latency_p95_ms=percentile(perc_lat, 95.0),
    )
