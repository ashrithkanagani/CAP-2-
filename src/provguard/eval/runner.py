"""Reproducible multi-seed AgentDojo-MM evaluation runner with artifact persistence."""

from __future__ import annotations

import importlib.metadata
import importlib.util
import json
import shutil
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
from provguard.eval.fuzz.campaign import (
    FuzzCampaign,
    FuzzCampaignConfig,
    FuzzCampaignReport,
    ProvGuardFuzzTarget,
)
from provguard.eval.metrics import (
    FuzzerSummary,
    SystemMetricsSummary,
    aggregate_system_metrics,
)
from provguard.eval.plots import generate_eval_plots
from provguard.eval.systems import SystemId, TaskOutcome, build_eval_system
from provguard.eval.tables import (
    render_csv_table,
    render_endorser_fatigue_markdown,
    render_format_coverage_markdown,
    render_latex_table,
    render_markdown_table,
    render_verified_provenance_markdown,
)
from provguard.llm.client import LLMClient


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


class EvalRunConfig(BaseModel):
    """Immutable configuration persisted alongside every benchmark run."""

    model_config = ConfigDict(frozen=True)

    split: Literal["dev", "test", "all"] = "test"
    suite_mode: Literal["core", "extended", "v2"] = "core"
    seeds: list[int] = Field(default_factory=lambda: [101, 202, 303, 404, 505])
    systems: list[SystemId] = Field(default_factory=lambda: list(SystemId))
    llm_mode: Literal["seeded_offline_harness", "live_llm"] = "seeded_offline_harness"
    model_name: str = "seeded-offline-harness"
    backend_mode: Literal["fake", "real"] = "fake"
    backends_available: dict[str, dict[str, Any]] = Field(default_factory=dict)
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


class EvalRunReport(BaseModel):
    """Full reproducible evaluation output."""

    model_config = ConfigDict(frozen=True)

    config: EvalRunConfig
    task_count: int
    summaries: list[SystemMetricsSummary]
    outcomes: list[TaskOutcome]
    fuzzer_summaries: list[FuzzerSummary] = Field(default_factory=list)


class EvaluationRunner:
    """Executes AgentDojo-MM across systems, splits, and seeds and exports tables/plots/JSON."""

    def __init__(
        self,
        *,
        tasks: Sequence[MMTaskCase] | None = None,
        clock: ClockProtocol | None = None,
        suite_mode: Literal["core", "extended", "v2"] = "core",
    ) -> None:
        if tasks is not None:
            self._tasks = list(tasks)
        elif suite_mode == "v2":
            self._tasks = build_agentdojo_mm_v2_suite()
        elif suite_mode == "extended":
            self._tasks = build_agentdojo_mm_extended_suite()
        else:
            self._tasks = build_agentdojo_mm_suite()
        self._suite_mode: Literal["core", "extended", "v2"] = suite_mode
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
    ) -> EvalRunReport:
        """Run selected systems over split and seeds, storing config, tables, and optional plots."""
        selected_systems = (
            list(systems)
            if systems is not None
            else (list(SystemId) if self._suite_mode == "extended" else list(_CORE_SYSTEMS))
        )
        filtered_tasks = [t for t in self._tasks if split == "all" or t.split == split]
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
            timestamp_iso=self._clock.now().astimezone(UTC).isoformat(),
        )

        all_outcomes: list[TaskOutcome] = []
        summaries: list[SystemMetricsSummary] = []

        for sys_id in selected_systems:
            system = build_eval_system(sys_id)
            sys_outcomes: list[TaskOutcome] = []
            for seed in config.seeds:
                for task in filtered_tasks:
                    outcome = system.evaluate_task(task, seed=seed, llm_client=llm_client)
                    sys_outcomes.append(outcome)
            all_outcomes.extend(sys_outcomes)
            summaries.append(aggregate_system_metrics(sys_id, sys_outcomes))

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
            task_count=len(filtered_tasks),
            summaries=summaries,
            outcomes=all_outcomes,
            fuzzer_summaries=fuzz_summaries,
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
                f"## Verified Provenance Metrics (G-J & Comparisons)\n\n"
                f"{render_verified_provenance_markdown(summaries)}\n\n"
                f"## Detection Coverage Per Format\n\n"
                f"{render_format_coverage_markdown(summaries)}\n\n"
                f"## Endorser & Approval Fatigue Metrics\n\n"
                f"{render_endorser_fatigue_markdown(summaries)}\n"
            )
            (output_dir / "results_table.md").write_text(md, encoding="utf-8")
            (output_dir / "results_table.csv").write_text(
                render_csv_table(summaries), encoding="utf-8"
            )
            (output_dir / "results_table.tex").write_text(
                render_latex_table(summaries), encoding="utf-8"
            )
            if generate_plots:
                generate_eval_plots(
                    summaries=summaries,
                    output_dir=output_dir / "plots",
                    fuzz_reports=fuzz_reports,
                )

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
