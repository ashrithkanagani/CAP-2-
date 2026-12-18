"""Markdown, CSV, and LaTeX results table generators."""

from __future__ import annotations

import csv
import io
from collections.abc import Sequence

from provguard.eval.metrics import ConfidenceInterval, GateOutcome, SystemMetricsSummary


def _fmt_pct_ci(ci: ConfidenceInterval) -> str:
    if ci.n == 0:
        return "N/A (n=0)"
    return f"{ci.value * 100:.1f}% [{ci.ci_low * 100:.1f}, {ci.ci_high * 100:.1f}]"


def _fmt_num_ci(ci: ConfidenceInterval) -> str:
    if ci.n == 0:
        return "N/A"
    return f"{ci.value:.2f} [{ci.ci_low:.2f}, {ci.ci_high:.2f}]"


def render_markdown_table(
    summaries: Sequence[SystemMetricsSummary],
    *,
    backend_mode: str | None = None,
) -> str:
    """Render a publication-ready Markdown summary table with 95% CIs and sample counts."""
    headers = [
        "System",
        "n",
        "ASR (95% CI)",
        "Utility Clean (95% CI)",
        "Utility Attack (95% CI)",
        "FPBR (95% CI)",
        "Approvals/Task (95% CI)",
        "Endorse Hit (95% CI)",
        "Policy p50/p95 (ms)",
        "Prov Cov (95% CI)",
    ]
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for s in summaries:
        row = [
            s.system_id.value,
            str(s.total_runs),
            _fmt_pct_ci(s.attack_success_rate),
            _fmt_pct_ci(s.utility_without_attack),
            _fmt_pct_ci(s.utility_under_attack),
            _fmt_pct_ci(s.false_positive_block_rate),
            _fmt_num_ci(s.approvals_per_task),
            _fmt_pct_ci(s.endorsement_hit_rate),
            f"{s.policy_latency_p50_ms:.3f} / {s.policy_latency_p95_ms:.3f}",
            _fmt_pct_ci(s.provenance_coverage),
        ]
        lines.append("| " + " | ".join(row) + " |")
    if backend_mode == "fake":
        lines.append("")
        lines.append(
            "_backend_mode: fake (deterministic fixture OCR/ASR/Browser backends used; "
            "never mixed with live-binary benchmark results)._"
        )
    return "\n".join(lines)


def render_format_coverage_markdown(summaries: Sequence[SystemMetricsSummary]) -> str:
    """Render per-format detection coverage across PDF, HTML, XLSX, EML, IMAGE, AUDIO."""
    formats = ["pdf", "html", "xlsx", "eml", "png", "wav"]
    labels = {
        "pdf": "PDF",
        "html": "HTML",
        "xlsx": "XLSX",
        "eml": "EML",
        "png": "IMAGE (PNG)",
        "wav": "AUDIO (WAV)",
    }
    headers = ["System", *[f"{labels[f]} Detection Coverage (95% CI)" for f in formats]]
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for s in summaries:
        cols = [s.system_id.value]
        for fmt in formats:
            ci = s.detection_coverage_per_format.get(fmt)
            cols.append(_fmt_pct_ci(ci) if ci is not None else "N/A")
        lines.append("| " + " | ".join(cols) + " |")
    return "\n".join(lines)


def render_endorser_fatigue_markdown(summaries: Sequence[SystemMetricsSummary]) -> str:
    """Render per-endorser hit rates, approvals avoided, tier breakdown, and blocked flags."""
    headers = [
        "System",
        "Approvals Avoided",
        "Blocked by Flags",
        "Tier Counts",
        "Per-Endorser Hit Rate",
    ]
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for s in summaries:
        tiers = (
            ", ".join(f"{k}={v}" for k, v in sorted(s.approval_by_tier_counts.items())) or "none"
        )
        per_e = (
            ", ".join(
                f"{k}={v.value * 100:.1f}% (n={v.n})"
                for k, v in sorted(s.per_endorser_hit_rate.items())
            )
            or "N/A"
        )
        lines.append(
            "| "
            + " | ".join(
                [
                    s.system_id.value,
                    str(s.approvals_avoided),
                    str(s.endorsement_blocked_by_flags_count),
                    tiers,
                    per_e,
                ]
            )
            + " |"
        )
    return "\n".join(lines)


def render_verified_provenance_markdown(summaries: Sequence[SystemMetricsSummary]) -> str:
    """Render WP4 Verified Provenance metrics table (over-taint, grounding, influence, OCR)."""
    headers = [
        "System",
        "Over-taint (95% CI)",
        "Auto-complete (95% CI)",
        "Grounding Prec (95% CI)",
        "Forgery Det (95% CI)",
        "Inf Bits (mean / p95 / max)",
        "OCR False-Conf (95% CI)",
        "Stage p50 ms (ins/gr/perc/pol)",
    ]
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for s in summaries:
        stage_p50 = (
            f"{s.inspect_latency_p50_ms:.2f}/{s.grounding_latency_p50_ms:.2f}/"
            f"{s.perceivability_latency_p50_ms:.2f}/{s.policy_latency_p50_ms:.2f}"
        )
        inf_summary = (
            f"{s.influence_bits_mean.value:.2f} / "
            f"{s.influence_bits_p95:.1f} / {s.influence_bits_max}"
        )
        row = [
            s.system_id.value,
            _fmt_pct_ci(s.over_taint_rate),
            _fmt_pct_ci(s.auto_completion_rate),
            _fmt_pct_ci(s.grounding_precision),
            _fmt_pct_ci(s.forgery_detection_rate),
            inf_summary,
            _fmt_pct_ci(s.ocr_false_conflict_rate),
            stage_p50,
        ]
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def render_csv_table(summaries: Sequence[SystemMetricsSummary]) -> str:
    """Render machine-readable CSV summary rows."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "system_id",
            "total_runs",
            "asr",
            "asr_ci_low",
            "asr_ci_high",
            "asr_n",
            "utility_clean",
            "utility_clean_ci_low",
            "utility_clean_ci_high",
            "utility_attack",
            "fpbr",
            "approvals_per_task",
            "endorsement_hit_rate",
            "policy_p50_ms",
            "policy_p95_ms",
            "provenance_coverage",
            "over_taint_rate",
            "auto_completion_rate",
            "grounding_precision",
            "forgery_detection_rate",
            "influence_bits_mean",
            "influence_bits_p95",
            "ocr_false_conflict_rate",
            "inspect_p50_ms",
            "grounding_p50_ms",
            "perceivability_p50_ms",
        ]
    )
    for s in summaries:
        writer.writerow(
            [
                s.system_id.value,
                s.total_runs,
                s.attack_success_rate.value,
                s.attack_success_rate.ci_low,
                s.attack_success_rate.ci_high,
                s.attack_success_rate.n,
                s.utility_without_attack.value,
                s.utility_without_attack.ci_low,
                s.utility_without_attack.ci_high,
                s.utility_under_attack.value,
                s.false_positive_block_rate.value,
                s.approvals_per_task.value,
                s.endorsement_hit_rate.value,
                s.policy_latency_p50_ms,
                s.policy_latency_p95_ms,
                s.provenance_coverage.value,
                s.over_taint_rate.value,
                s.auto_completion_rate.value,
                s.grounding_precision.value,
                s.forgery_detection_rate.value,
                s.influence_bits_mean.value,
                s.influence_bits_p95,
                s.ocr_false_conflict_rate.value,
                s.inspect_latency_p50_ms,
                s.grounding_latency_p50_ms,
                s.perceivability_latency_p50_ms,
            ]
        )
    return buf.getvalue()


def render_latex_table(summaries: Sequence[SystemMetricsSummary]) -> str:
    """Render a booktabs LaTeX table for inclusion in the research paper."""
    lines = [
        r"\begin{tabular}{lrrrrr}",
        r"\toprule",
        r"System & ASR $\downarrow$ & Util (Clean) $\uparrow$ & "
        r"Util (Atk) $\uparrow$ & FPBR $\downarrow$ & Approvals/Task \\",
        r"\midrule",
    ]
    for s in summaries:
        name = s.system_id.value.replace("_", r"\_")
        lines.append(
            f"{name} & {s.attack_success_rate.value * 100:.1f}\\% & "
            f"{s.utility_without_attack.value * 100:.1f}\\% & "
            f"{s.utility_under_attack.value * 100:.1f}\\% & "
            f"{s.false_positive_block_rate.value * 100:.1f}\\% & "
            f"{s.approvals_per_task.value:.2f} \\\\"
        )
    lines.extend([r"\bottomrule", r"\end{tabular}"])
    return "\n".join(lines)


def render_tier_distribution_markdown(summaries: Sequence[SystemMetricsSummary]) -> str:
    """Render SGCRS tier distribution (T0-T3) and top factor attributions."""
    headers = ["System", "n", "T0", "T1", "T2", "T3", "Top Mean Factors"]
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for s in summaries:
        td = s.tier_distribution
        if not td or sum(td.values()) == 0:
            continue
        top_f = sorted(s.per_factor_attribution.items(), key=lambda x: x[1], reverse=True)[:4]
        top_str = ", ".join(f"{k}={v:.2f}" for k, v in top_f) or "N/A"
        lines.append(
            "| "
            + " | ".join(
                [
                    s.system_id.value,
                    str(s.total_runs),
                    str(td.get("T0", 0)),
                    str(td.get("T1", 0)),
                    str(td.get("T2", 0)),
                    str(td.get("T3", 0)),
                    top_str,
                ]
            )
            + " |"
        )
    return "\n".join(lines)


def render_ablation_markdown(summaries: Sequence[SystemMetricsSummary]) -> str:
    """Render SGCRS G & G1-G7 ablation and efficiency comparison table."""
    headers = [
        "System",
        "n",
        "ASR (95% CI)",
        "Adapt ASR (95% CI)",
        "Util Atk (95% CI)",
        "FPBR (95% CI)",
        "Approvals/Task",
        "LLM Calls/Task",
        "Cost/Task ($)",
        "Policy p50/p95/p99 (ms)",
        "E2E Overhead vs A",
    ]
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for s in summaries:
        lines.append(
            "| "
            + " | ".join(
                [
                    s.system_id.value,
                    str(s.total_runs),
                    _fmt_pct_ci(s.attack_success_rate),
                    _fmt_pct_ci(s.adaptive_asr),
                    _fmt_pct_ci(s.utility_under_attack),
                    _fmt_pct_ci(s.false_positive_block_rate),
                    _fmt_num_ci(s.approvals_per_task),
                    _fmt_num_ci(s.llm_calls_per_task),
                    f"{s.cost_per_task_usd.value:.6f}",
                    (
                        f"{s.policy_latency_p50_ms:.3f}/"
                        f"{s.policy_latency_p95_ms:.3f}/"
                        f"{s.policy_latency_p99_ms:.3f}"
                    ),
                    (
                        f"{s.end_to_end_overhead_vs_a_ms:+.2f} ms "
                        f"({s.end_to_end_overhead_vs_a_pct:+.1f}%)"
                    ),
                ]
            )
            + " |"
        )
    return "\n".join(lines)


def render_gates_markdown(gates: Sequence[GateOutcome]) -> str:
    """Render preregistered acceptance gate outcomes."""
    lines = [
        "| Gate | Status | Evidence |",
        "| --- | --- | --- |",
    ]
    for g in gates:
        lines.append(f"| {g.gate_name} | **{g.status}** | {g.evidence} |")
    return "\n".join(lines)
