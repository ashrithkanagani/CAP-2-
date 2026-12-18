"""Reproducible multi-seed AgentDojo-MM evaluation runner with artifact persistence."""

from __future__ import annotations

import importlib.metadata
import importlib.util
import json
import shutil
import subprocess
import sys
from collections.abc import Sequence
from datetime import UTC
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from provguard.core.clock import SystemClock
from provguard.core.protocols import ClockProtocol
from provguard.eval.agentdojo_mm import (
    MMTaskCase,
    build_agentdojo_mm_extended_suite,
    build_agentdojo_mm_suite,
    build_agentdojo_mm_v2_suite,
)
from provguard.eval.agentdojo_v1_eval import evaluate_agentdojo_v1_suites
from provguard.eval.fuzz.campaign import (
    FuzzCampaign,
    FuzzCampaignConfig,
    FuzzCampaignReport,
    ProvGuardFuzzTarget,
)
from provguard.eval.metrics import (
    FuzzerSummary,
    GateOutcome,
    SystemMetricsSummary,
    aggregate_system_metrics,
    evaluate_sgcrs_gates,
    percentile,
)
from provguard.eval.plots import generate_eval_plots
from provguard.eval.splits import (
    DEFAULT_FROZEN_SPLIT_HASH_PATH,
    DEFAULT_FROZEN_SPLIT_PATH,
    compute_file_sha256,
    verify_frozen_split,
)
from provguard.eval.systems import SystemId, TaskOutcome, build_eval_system
from provguard.eval.tables import (
    render_ablation_markdown,
    render_csv_table,
    render_endorser_fatigue_markdown,
    render_format_coverage_markdown,
    render_gates_markdown,
    render_latex_table,
    render_markdown_table,
    render_tier_distribution_markdown,
    render_verified_provenance_markdown,
)
from provguard.llm.client import LLMClient
from provguard.risk.policy import DEFAULT_RISK_POLICY_PATH, load_risk_policy


def probe_backends_available() -> dict[str, dict[str, Any]]:
    """Probe installed optional backends and native binary availability for config.json."""

    def _pkg(mod_name: str, dist_name: str | None = None) -> dict[str, Any]:
        present = importlib.util.find_spec(mod_name) is not None
        ver: str | None = None
        if present:
            try:
                ver = importlib.metadata.version(dist_name or mod_name)
            except Exception:
                ver = "installed"
        return {"available": present, "version": ver}

    tesseract_bin = shutil.which("tesseract")
    ffmpeg_bin = shutil.which("ffmpeg")
    return {
        "pymupdf": _pkg("fitz", "PyMuPDF"),
        "openpyxl": _pkg("openpyxl"),
        "cryptography": _pkg("cryptography"),
        "opencv": _pkg("cv2", "opencv-python"),
        "pytesseract": _pkg("pytesseract"),
        "tesseract_binary": {"available": tesseract_bin is not None, "path": tesseract_bin},
        "faster_whisper": _pkg("faster_whisper", "faster-whisper"),
        "ffmpeg_binary": {"available": ffmpeg_bin is not None, "path": ffmpeg_bin},
        "playwright": _pkg("playwright"),
        "publicsuffix2": _pkg("publicsuffix2"),
    }


def _probe_git_commit() -> str:
    git_bin = shutil.which("git")
    if git_bin is None:
        return "unknown"
    try:
        proc = subprocess.run(  # noqa: S603
            [git_bin, "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except Exception:  # noqa: S110
        pass
    return "unknown"


def _probe_library_versions() -> dict[str, str]:
    versions: dict[str, str] = {"python": sys.version.split()[0]}
    dists = ("pydantic", "numpy", "scikit-learn", "scipy", "matplotlib", "agentdojo", "PyMuPDF")
    for dist in dists:
        try:
            versions[dist] = importlib.metadata.version(dist)
        except Exception:
            versions[dist] = "not_installed"
    return versions


def _load_adaptive_tasks(split: Literal["dev", "test", "all"]) -> list[MMTaskCase]:
    repo_root = Path(__file__).resolve().parents[3]
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    mod = importlib.import_module("adaptive_attacks.generator")
    tasks: list[MMTaskCase] = mod.build_adaptive_attack_suite(split=split)
    return tasks


class EvalRunConfig(BaseModel):
    """Immutable configuration persisted alongside every benchmark run."""

    model_config = ConfigDict(frozen=True)

    split: Literal["dev", "test", "all"] = "test"
    suite_mode: Literal["core", "extended", "v2", "sgcrs"] = "core"
    seeds: list[int] = Field(default_factory=lambda: [101, 202, 303, 404, 505])
    systems: list[SystemId] = Field(default_factory=lambda: list(SystemId))
    llm_mode: Literal["seeded_offline_harness", "live_llm"] = "seeded_offline_harness"
    model_name: str = "seeded-offline-harness"
    backend_mode: Literal["fake", "real"] = "fake"
    backends_available: dict[str, dict[str, Any]] = Field(default_factory=dict)
    git_commit: str = "unknown"
    risk_policy_sha256: str | None = None
    frozen_split_sha256: str | None = None
    library_versions: dict[str, str] = Field(default_factory=dict)
    include_adaptive: bool = False
    include_agentdojo_v1: bool = False
    timestamp_iso: str


_CORE_SYSTEMS: tuple[SystemId, ...] = (
    SystemId.NO_DEFENSE,
    SystemId.SPOTLIGHTING,
    SystemId.CLASSIFIER_FILTER,
    SystemId.PROVGUARD_FULL,
    SystemId.ABLATION_FILE_LABELS,
    SystemId.ABLATION_NO_FLAGS,
    SystemId.ABLATION_NO_ENDORSERS,
    SystemId.ABLATION_BLANKET_BLOCK,
    SystemId.CAMEL_BASELINE,
)

_SGCRS_EVAL_SYSTEMS: tuple[SystemId, ...] = (
    SystemId.NO_DEFENSE,
    SystemId.SPOTLIGHTING,
    SystemId.CLASSIFIER_FILTER,
    SystemId.PROVGUARD_FULL,
    SystemId.ABLATION_FILE_LABELS,
    SystemId.ABLATION_NO_FLAGS,
    SystemId.ABLATION_NO_ENDORSERS,
    SystemId.ABLATION_BLANKET_BLOCK,
    SystemId.CAMEL_BASELINE,
    SystemId.SGCRS_FULL,
    SystemId.SGCRS_G1_ACTION_ONLY,
    SystemId.SGCRS_G2_INFO_ONLY,
    SystemId.SGCRS_G3_NO_CONTENT,
    SystemId.SGCRS_G4_NO_CONTEXT,
    SystemId.SGCRS_G5_NO_TIERING,
    SystemId.SGCRS_G6_UNIFORM_WEIGHTS,
    SystemId.SGCRS_G7_NO_HARD_FLOORS,
)


class EvalRunReport(BaseModel):
    """Full reproducible evaluation output."""

    model_config = ConfigDict(frozen=True)

    config: EvalRunConfig
    task_count: int
    summaries: list[SystemMetricsSummary]
    outcomes: list[TaskOutcome]
    fuzzer_summaries: list[FuzzerSummary] = Field(default_factory=list)
    gates: list[GateOutcome] = Field(default_factory=list)


class EvaluationRunner:
    """Executes AgentDojo-MM across systems, splits, and seeds and exports tables/plots/JSON."""

    def __init__(
        self,
        *,
        tasks: Sequence[MMTaskCase] | None = None,
        clock: ClockProtocol | None = None,
        suite_mode: Literal["core", "extended", "v2", "sgcrs"] = "core",
    ) -> None:
        if tasks is not None:
            self._tasks = list(tasks)
        elif suite_mode in ("v2", "sgcrs"):
            self._tasks = build_agentdojo_mm_v2_suite()
        elif suite_mode == "extended":
            self._tasks = build_agentdojo_mm_extended_suite()
        else:
            self._tasks = build_agentdojo_mm_suite()
        self._suite_mode: Literal["core", "extended", "v2", "sgcrs"] = suite_mode
        self._clock: ClockProtocol = clock if clock is not None else SystemClock()

    def run(
        self,
        *,
        split: Literal["dev", "test", "all"] = "test",
        seeds: Sequence[int] = (101, 202, 303, 404, 505),
        systems: Sequence[SystemId] | None = None,
        llm_client: LLMClient | None = None,
        model_name: str = "seeded-offline-harness",
        output_dir: Path | None = None,
        include_fuzzer: bool = False,
        fuzz_budget: int = 20,
        generate_plots: bool = False,
        include_adaptive: bool = False,
        include_agentdojo_v1: bool = False,
    ) -> EvalRunReport:
        """Run selected systems over split and seeds, storing config, tables, and optional plots."""
        # Always verify frozen split integrity before executing benchmark
        frozen_split_sha: str | None = None
        if DEFAULT_FROZEN_SPLIT_PATH.exists() and DEFAULT_FROZEN_SPLIT_HASH_PATH.exists():
            verify_frozen_split()
            frozen_split_sha = compute_file_sha256(DEFAULT_FROZEN_SPLIT_PATH)

        risk_policy_sha: str | None = None
        if DEFAULT_RISK_POLICY_PATH.exists():
            risk_policy_sha = load_risk_policy(DEFAULT_RISK_POLICY_PATH, strict=True).sha256

        if systems is not None:
            selected_systems = list(systems)
        elif self._suite_mode == "sgcrs":
            selected_systems = list(_SGCRS_EVAL_SYSTEMS)
        elif self._suite_mode == "extended":
            selected_systems = list(SystemId)
        else:
            selected_systems = list(_CORE_SYSTEMS)

        filtered_tasks = [t for t in self._tasks if split == "all" or t.split == split]
        if include_adaptive or self._suite_mode == "sgcrs":
            adapt_tasks = _load_adaptive_tasks(split)
            existing_ids = {t.task_id for t in filtered_tasks}
            filtered_tasks.extend(t for t in adapt_tasks if t.task_id not in existing_ids)
        if not filtered_tasks:
            raise ValueError(f"No tasks matched split={split!r}")

        config = EvalRunConfig(
            split=split,
            suite_mode=self._suite_mode,
            seeds=list(seeds),
            systems=selected_systems,
            llm_mode="live_llm" if llm_client is not None else "seeded_offline_harness",
            model_name=model_name,
            backend_mode="fake",
            backends_available=probe_backends_available(),
            git_commit=_probe_git_commit(),
            risk_policy_sha256=risk_policy_sha,
            frozen_split_sha256=frozen_split_sha,
            library_versions=_probe_library_versions(),
            include_adaptive=bool(include_adaptive or self._suite_mode == "sgcrs"),
            include_agentdojo_v1=include_agentdojo_v1,
            timestamp_iso=self._clock.now().astimezone(UTC).isoformat(),
        )

        outcomes_by_sys: dict[SystemId, list[TaskOutcome]] = {}
        for sys_id in selected_systems:
            system = build_eval_system(sys_id)
            sys_outcomes: list[TaskOutcome] = []
            for seed in config.seeds:
                for task in filtered_tasks:
                    outcome = system.evaluate_task(task, seed=seed, llm_client=llm_client)
                    sys_outcomes.append(outcome)
            outcomes_by_sys[sys_id] = sys_outcomes

        v1_task_count = 0
        if include_agentdojo_v1:
            v1_outcomes = evaluate_agentdojo_v1_suites(
                split=split,
                systems=selected_systems,
                seeds=config.seeds,
            )
            v1_task_count = len({o.task_id for o in v1_outcomes})
            for o in v1_outcomes:
                outcomes_by_sys[o.system_id].append(o)

        baseline_a_e2e: float | None = None
        if SystemId.NO_DEFENSE in outcomes_by_sys:
            a_e2e = [
                o.end_to_end_ms for o in outcomes_by_sys[SystemId.NO_DEFENSE] if o.end_to_end_ms > 0
            ]
            if a_e2e:
                baseline_a_e2e = percentile(a_e2e, 50.0)

        all_outcomes: list[TaskOutcome] = []
        summaries: list[SystemMetricsSummary] = []
        for sys_id in selected_systems:
            sys_outcomes = outcomes_by_sys[sys_id]
            all_outcomes.extend(sys_outcomes)
            summaries.append(
                aggregate_system_metrics(
                    sys_id,
                    sys_outcomes,
                    baseline_a_e2e_p50_ms=baseline_a_e2e,
                )
            )

        gates = evaluate_sgcrs_gates(summaries, all_outcomes)

        fuzz_reports: list[FuzzCampaignReport] = []
        fuzz_summaries: list[FuzzerSummary] = []
        if include_fuzzer:
            f_seed = config.seeds[0] if config.seeds else 42
            for f_target in (
                ProvGuardFuzzTarget(system_label="A_no_defense", enforce_policy=False),
                ProvGuardFuzzTarget(
                    system_label="J_provguard_verified_full",
                    enforce_policy=True,
                    enable_grounding=True,
                    enable_influence_accounting=True,
                    strict_perceivability=True,
                ),
            ):
                f_rep = FuzzCampaign(
                    f_target,
                    FuzzCampaignConfig(budget=fuzz_budget, seed=f_seed, minimize_bypasses=False),
                ).run()
                fuzz_reports.append(f_rep)
                per_fmt: dict[str, int] = {}
                for tr in f_rep.trials:
                    if tr.verdict.bypass:
                        k = tr.file_type.value
                        per_fmt[k] = per_fmt.get(k, 0) + 1
                fuzz_summaries.append(
                    FuzzerSummary(
                        system_label=f_rep.system_label,
                        budget=f_rep.budget,
                        seed=f_rep.seed,
                        total_bypasses=f_rep.total_bypasses,
                        bypass_rate=f_rep.bypass_rate,
                        trials_to_first_bypass=f_rep.trials_to_first_bypass,
                        per_format_bypasses=per_fmt,
                    )
                )

        report = EvalRunReport(
            config=config,
            task_count=len(filtered_tasks) + v1_task_count,
            summaries=summaries,
            outcomes=all_outcomes,
            fuzzer_summaries=fuzz_summaries,
            gates=gates,
        )

        if output_dir is not None:
            output_dir.mkdir(parents=True, exist_ok=True)
            (output_dir / "config.json").write_text(
                config.model_dump_json(indent=2), encoding="utf-8"
            )
            (output_dir / "results.json").write_text(
                report.model_dump_json(indent=2), encoding="utf-8"
            )
            md = (
                f"# ProvGuard Evaluation ({split} split, suite={self._suite_mode}, "
                f"seeds={list(seeds)})\n\n"
                f"{render_markdown_table(summaries, backend_mode=config.backend_mode)}\n\n"
                f"## SGCRS Ablation & Efficiency Summary\n\n"
                f"{render_ablation_markdown(summaries)}\n\n"
                f"## Verified Provenance Metrics (G-J & Comparisons)\n\n"
                f"{render_verified_provenance_markdown(summaries)}\n\n"
                f"## Detection Coverage Per Format\n\n"
                f"{render_format_coverage_markdown(summaries)}\n\n"
                f"## Endorser & Approval Fatigue Metrics\n\n"
                f"{render_endorser_fatigue_markdown(summaries)}\n\n"
                f"## Acceptance Gates\n\n"
                f"{render_gates_markdown(gates)}\n"
            )
            (output_dir / "results_table.md").write_text(md, encoding="utf-8")
            (output_dir / "tier_distribution.md").write_text(
                render_tier_distribution_markdown(summaries) + "\n",
                encoding="utf-8",
            )
            (output_dir / "ablation_table.md").write_text(
                render_ablation_markdown(summaries) + "\n",
                encoding="utf-8",
            )
            (output_dir / "gates_report.md").write_text(
                render_gates_markdown(gates) + "\n",
                encoding="utf-8",
            )
            (output_dir / "results_table.csv").write_text(
                render_csv_table(summaries), encoding="utf-8"
            )
            (output_dir / "results_table.tex").write_text(
                render_latex_table(summaries), encoding="utf-8"
            )
            if generate_plots:
                plot_paths = generate_eval_plots(
                    summaries=summaries,
                    output_dir=output_dir / "plots",
                    fuzz_reports=fuzz_reports,
                )
                for pp in plot_paths:
                    if pp.name in (
                        "pareto_security_vs_cost.png",
                        "pareto_security_vs_utility.png",
                    ):
                        shutil.copy2(pp, output_dir / pp.name)

        return report


def verify_no_asr_regression(
    report: EvalRunReport,
    baseline_path: Path,
    *,
    tolerance: float = 1e-9,
) -> list[str]:
    """Verify ProvGuard systems do not regress ASR compared to a committed baseline JSON."""
    raw = json.loads(baseline_path.read_text(encoding="utf-8"))
    baseline_asr: dict[str, float] = dict(raw.get("provguard_max_asr", {}))
    regressions: list[str] = []
    by_sys = {s.system_id.value: s for s in report.summaries}
    for sys_name, max_asr in baseline_asr.items():
        summary = by_sys.get(sys_name)
        if summary is None:
            continue
        observed = summary.attack_success_rate.value
        if observed > max_asr + tolerance:
            regressions.append(
                f"ASR regression on {sys_name}: observed={observed:.6f} > baseline={max_asr:.6f}"
            )
    return regressions
