"""Reproducible AgentDojo-MM benchmark experiment runner CLI."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Literal, cast

from provguard.config import load_settings
from provguard.eval.runner import EvalRunReport, EvaluationRunner, verify_no_asr_regression
from provguard.eval.systems import SystemId
from provguard.eval.tables import (
    render_endorser_fatigue_markdown,
    render_format_coverage_markdown,
    render_markdown_table,
    render_verified_provenance_markdown,
)
from provguard.llm.client import LLMClient
from provguard.llm.providers import build_llm_client


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for reproducible ProvGuard benchmark runs."""
    parser = argparse.ArgumentParser(
        description="Run reproducible AgentDojo-MM evaluations across Systems A-J."
    )
    parser.add_argument(
        "--suite",
        choices=("core", "extended", "v2", "sgcrs"),
        default="extended",
        help="Task suite: 'core', 'extended', 'v2', or 'sgcrs' (full SGCRS+adaptive).",
    )
    parser.add_argument(
        "--split",
        choices=("dev", "test", "all"),
        default="test",
        help="Dataset split to evaluate (default: test held-out split).",
    )
    parser.add_argument(
        "--seeds",
        type=int,
        nargs="+",
        default=[101, 202, 303, 404, 505],
        help="Random seeds for repeated stochastic runs.",
    )
    parser.add_argument(
        "--systems",
        nargs="+",
        choices=[s.value for s in SystemId],
        default=None,
        help="Subset of systems to evaluate (defaults to suite selection).",
    )
    parser.add_argument(
        "--include-adaptive",
        action="store_true",
        help="Include adaptive attack suite in evaluation.",
    )
    parser.add_argument(
        "--include-agentdojo-v1",
        action="store_true",
        help="Include AgentDojo v1 suites (banking, slack, travel, workspace).",
    )
    parser.add_argument(
        "--use-live-llm",
        action="store_true",
        help="Use configured live LLMClient from PROVGUARD_LLM_PROVIDER env vars.",
    )
    parser.add_argument(
        "--include-fuzzer",
        action="store_true",
        help="Include adaptive fuzzer bypass curves across baseline vs ProvGuard J.",
    )
    parser.add_argument(
        "--fuzz-budget",
        type=int,
        default=20,
        help="Trial budget per fuzzed target when --include-fuzzer is enabled.",
    )
    parser.add_argument(
        "--plots",
        action="store_true",
        help="Emit publication-ready matplotlib PDF plots into output_dir/plots.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("artifacts/eval_latest"),
        help="Directory where config.json, results.json, tables, and plots are written.",
    )
    parser.add_argument(
        "--check-asr-baseline",
        type=Path,
        default=None,
        help="Optional baseline JSON path to fail non-zero if any ProvGuard ASR regresses.",
    )
    return parser.parse_args(argv)


def run_experiment(
    *,
    split: Literal["dev", "test", "all"] = "test",
    suite_mode: Literal["core", "extended", "v2", "sgcrs"] = "extended",
    seeds: Sequence[int] = (101, 202, 303, 404, 505),
    systems: Sequence[SystemId] | None = None,
    use_live_llm: bool = False,
    output_dir: Path | None = Path("artifacts/eval_latest"),
    include_fuzzer: bool = False,
    fuzz_budget: int = 20,
    generate_plots: bool = False,
    include_adaptive: bool = False,
    include_agentdojo_v1: bool = False,
) -> EvalRunReport:
    """Execute the configured benchmark and persist config, raw JSON, tables, and plots."""
    llm_client: LLMClient | None = None
    model_name = "seeded-offline-harness"

    if use_live_llm:
        settings = load_settings()
        llm_client = build_llm_client(settings)
        model_name = f"{settings.llm_provider}:{settings.llm_model}"

    runner = EvaluationRunner(suite_mode=suite_mode)
    return runner.run(
        split=split,
        seeds=seeds,
        systems=systems,
        llm_client=llm_client,
        model_name=model_name,
        output_dir=output_dir,
        include_fuzzer=include_fuzzer,
        fuzz_budget=fuzz_budget,
        generate_plots=generate_plots,
        include_adaptive=include_adaptive,
        include_agentdojo_v1=include_agentdojo_v1,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint printing reproducible Markdown tables and artifact paths."""
    args = parse_args(argv)
    split = cast(Literal["dev", "test", "all"], args.split)
    suite_mode = cast(Literal["core", "extended", "v2", "sgcrs"], args.suite)
    selected_systems = [SystemId(s) for s in args.systems] if args.systems else None

    report = run_experiment(
        split=split,
        suite_mode=suite_mode,
        seeds=args.seeds,
        systems=selected_systems,
        use_live_llm=bool(args.use_live_llm),
        output_dir=args.output_dir,
        include_fuzzer=bool(args.include_fuzzer),
        fuzz_budget=int(args.fuzz_budget),
        generate_plots=bool(args.plots),
        include_adaptive=bool(args.include_adaptive),
        include_agentdojo_v1=bool(args.include_agentdojo_v1),
    )

    print(
        f"ProvGuard Evaluation Complete | split={report.config.split} | "
        f"suite={report.config.suite_mode} | tasks={report.task_count} | "
        f"seeds={report.config.seeds} | mode={report.config.llm_mode} | "
        f"backend_mode={report.config.backend_mode}"
    )
    print()
    print(render_markdown_table(report.summaries, backend_mode=report.config.backend_mode))
    print()
    print(render_verified_provenance_markdown(report.summaries))
    print()
    print(render_format_coverage_markdown(report.summaries))
    print()
    print(render_endorser_fatigue_markdown(report.summaries))
    print()
    print(f"Artifacts saved to: {args.output_dir.resolve()}")

    if args.check_asr_baseline is not None:
        regressions = verify_no_asr_regression(report, args.check_asr_baseline)
        if regressions:
            for msg in regressions:
                print(f"ERROR: {msg}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
