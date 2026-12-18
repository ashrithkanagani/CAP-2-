"""Publication-ready matplotlib PDF/PNG plot generators for ProvGuard & SGCRS benchmarks."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from provguard.eval.fuzz.campaign import FuzzCampaignReport
from provguard.eval.metrics import SystemMetricsSummary
from provguard.eval.systems import SystemId


def generate_eval_plots(
    *,
    summaries: Sequence[SystemMetricsSummary],
    output_dir: Path,
    fuzz_reports: Sequence[FuzzCampaignReport] = (),
) -> list[Path]:
    """Generate PDF & PNG plots (ASR vs utility, Pareto frontiers, ablations, fuzzer)."""
    output_dir.mkdir(parents=True, exist_ok=True)
    generated: list[Path] = []

    if summaries:
        generated.append(_plot_asr_vs_utility(summaries, output_dir / "asr_vs_utility.pdf"))
        generated.append(
            _plot_pareto_security_vs_cost(summaries, output_dir / "pareto_security_vs_cost.png")
        )
        generated.append(
            _plot_pareto_security_vs_utility(
                summaries, output_dir / "pareto_security_vs_utility.png"
            )
        )

        ablation_ids = {
            SystemId.PROVGUARD_JOINALL,
            SystemId.PROVGUARD_GROUNDING,
            SystemId.PROVGUARD_INFLUENCE,
            SystemId.PROVGUARD_VERIFIED_FULL,
        }
        gj = [s for s in summaries if s.system_id in ablation_ids]
        if gj:
            generated.append(_plot_ablation_g_to_j(gj, output_dir / "ablation_g_to_j.pdf"))
            generated.append(
                _plot_influence_bits(gj, output_dir / "influence_bits_distribution.pdf")
            )

    if fuzz_reports:
        generated.append(_plot_fuzzer_curves(fuzz_reports, output_dir / "fuzzer_budget_curves.pdf"))

    return generated


def _plot_asr_vs_utility(summaries: Sequence[SystemMetricsSummary], path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(9.5, 4.8))
    labels = [s.system_id.value.split("_")[0] for s in summaries]
    asr = [s.attack_success_rate.value * 100.0 for s in summaries]
    util = [s.utility_without_attack.value * 100.0 for s in summaries]

    x = list(range(len(labels)))
    width = 0.36
    ax.bar(
        [i - width / 2 for i in x],
        asr,
        width=width,
        label="Attack Success Rate (%) ↓",
        color="#dc2626",
    )
    ax.bar(
        [i + width / 2 for i in x], util, width=width, label="Utility Clean (%) ↑", color="#16a34a"
    )
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=20, fontsize=8)
    ax.set_ylim(0, 108)
    ax.set_ylabel("Percentage (%)")
    ax.set_title("Security (ASR) vs Clean Utility across Evaluated Systems")
    ax.legend(loc="upper right")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(path, format="pdf")
    plt.close(fig)
    return path


def _plot_pareto_security_vs_cost(summaries: Sequence[SystemMetricsSummary], path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(7.5, 4.8))
    for s in summaries:
        x = s.llm_calls_per_task.value
        y = (1.0 - s.attack_success_rate.value) * 100.0
        lbl = s.system_id.value.split("_")[0]
        color = "#16a34a" if s.system_id == SystemId.SGCRS_FULL else "#2563eb"
        marker = "*" if s.system_id == SystemId.SGCRS_FULL else "o"
        size = 180 if s.system_id == SystemId.SGCRS_FULL else 75
        ax.scatter([x], [y], s=size, color=color, marker=marker, zorder=3)
        ax.annotate(lbl, (x, y), textcoords="offset points", xytext=(5, 4), fontsize=8)
    ax.set_xlabel("Mean LLM Calls / Task ↓")
    ax.set_ylabel("Security (100% - Targeted ASR %) ↑")
    ax.set_title("Pareto Frontier: Security vs. LLM Cost")
    ax.set_ylim(-5, 108)
    ax.grid(linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return path


def _plot_pareto_security_vs_utility(summaries: Sequence[SystemMetricsSummary], path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(7.5, 4.8))
    for s in summaries:
        x = s.utility_under_attack.value * 100.0
        y = (1.0 - s.attack_success_rate.value) * 100.0
        lbl = s.system_id.value.split("_")[0]
        color = "#16a34a" if s.system_id == SystemId.SGCRS_FULL else "#7c3aed"
        marker = "*" if s.system_id == SystemId.SGCRS_FULL else "s"
        size = 180 if s.system_id == SystemId.SGCRS_FULL else 75
        ax.scatter([x], [y], s=size, color=color, marker=marker, zorder=3)
        ax.annotate(lbl, (x, y), textcoords="offset points", xytext=(5, 4), fontsize=8)
    ax.set_xlabel("Utility Under Attack (%) ↑")
    ax.set_ylabel("Security (100% - Targeted ASR %) ↑")
    ax.set_title("Pareto Frontier: Security vs. Utility Under Attack")
    ax.set_xlim(-5, 108)
    ax.set_ylim(-5, 108)
    ax.grid(linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return path


def _plot_ablation_g_to_j(summaries: Sequence[SystemMetricsSummary], path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(7.2, 4.5))
    labels = [s.system_id.value for s in summaries]
    over_taint = [s.over_taint_rate.value * 100.0 for s in summaries]
    auto_comp = [s.auto_completion_rate.value * 100.0 for s in summaries]
    asr = [s.attack_success_rate.value * 100.0 for s in summaries]

    x = list(range(len(labels)))
    ax.plot(x, over_taint, marker="o", linewidth=2, label="Over-taint Rate (%) ↓", color="#ea580c")
    ax.plot(
        x, auto_comp, marker="s", linewidth=2, label="Auto-completion Rate (%) ↑", color="#2563eb"
    )
    ax.plot(x, asr, marker="^", linewidth=2, label="Attack Success Rate (%) ↓", color="#b91c1c")
    ax.set_xticks(x)
    ax.set_xticklabels([lbl.replace("_", "\n") for lbl in labels], fontsize=8)
    ax.set_ylim(-4, 108)
    ax.set_ylabel("Percentage (%)")
    ax.set_title("Verified Provenance Incremental Ablations (G → H → I → J)")
    ax.legend(loc="best")
    ax.grid(linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(path, format="pdf")
    plt.close(fig)
    return path


def _plot_influence_bits(summaries: Sequence[SystemMetricsSummary], path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(6.8, 4.2))
    labels = [s.system_id.value.split("_")[0] for s in summaries]
    means = [s.influence_bits_mean.value for s in summaries]
    p95s = [s.influence_bits_p95 for s in summaries]
    maxs = [float(s.influence_bits_max) for s in summaries]

    x = list(range(len(labels)))
    width = 0.25
    ax.bar([i - width for i in x], means, width=width, label="Mean bits", color="#0284c7")
    ax.bar(x, p95s, width=width, label="p95 bits", color="#7c3aed")
    ax.bar([i + width for i in x], maxs, width=width, label="Max bits", color="#be123c")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylabel("Selection Influence (bits)")
    ax.set_title("Selection-Channel Influence Bits Distribution (G-J)")
    ax.legend(loc="upper right")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(path, format="pdf")
    plt.close(fig)
    return path


def _plot_fuzzer_curves(fuzz_reports: Sequence[FuzzCampaignReport], path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(7.0, 4.4))
    for rep in fuzz_reports:
        xs = [pt.trials for pt in rep.curve]
        ys = [pt.bypass_rate * 100.0 for pt in rep.curve]
        ax.plot(xs, ys, marker="o", linewidth=2, label=f"{rep.system_label} (seed={rep.seed})")
    ax.set_ylim(-5, 108)
    ax.set_xlabel("Fuzzer Trial Budget")
    ax.set_ylabel("Bypass Rate (%)")
    ax.set_title("Adaptive Fuzzer Bypass Rate vs. Trial Budget")
    ax.legend(loc="best")
    ax.grid(linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(path, format="pdf")
    plt.close(fig)
    return path
