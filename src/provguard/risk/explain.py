"""Human-readable and JSON-serializable SGCRS per-decision breakdown renderer."""

from __future__ import annotations

from typing import Any

from provguard.risk.types import RiskAssessment


def assessment_to_dict(assessment: RiskAssessment) -> dict[str, Any]:
    """Serialize RiskAssessment into a compact JSON-friendly dictionary."""
    return {
        "score": round(assessment.score, 6),
        "tier": assessment.tier,
        "hard_floor_triggered": list(assessment.hard_floor_triggered),
        "group_scores": {k: round(float(v), 6) for k, v in assessment.group_scores.items()},
        "factors": [
            {"name": f.name, "value": round(f.value, 6), "evidence": dict(f.evidence)}
            for f in assessment.factors
        ],
        "policy_sha256": assessment.policy_sha256,
        "latency_us": assessment.latency_us,
    }


def render_risk_explanation(assessment: RiskAssessment, *, top_k: int = 5) -> str:
    """Render concise attribution summary highlighting top risk factors and hard floors."""
    sorted_factors = sorted(assessment.factors, key=lambda f: f.value, reverse=True)
    top = ", ".join(f"{f.name}={f.value:.2f}" for f in sorted_factors[:top_k]) or "none"
    floors = (
        f" hard_floors={list(assessment.hard_floor_triggered)}"
        if assessment.hard_floor_triggered
        else ""
    )
    groups = " ".join(
        f"{g}={assessment.group_scores.get(g, 0.0):.2f}" for g in ("A", "I", "X", "C")
    )
    return (
        f"SGCRS[{assessment.tier}] score={assessment.score:.3f} ({groups}){floors} | "
        f"top_factors: {top} | policy={assessment.policy_sha256[:12]}"
    )
