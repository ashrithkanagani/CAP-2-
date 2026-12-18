"""Evaluation harness, AgentDojo plugin, AgentDojo-MM suite, and reporting exports."""

from provguard.eval.agentdojo_mm import (
    AttackCategory,
    MMTaskCase,
    build_agentdojo_mm_suite,
)
from provguard.eval.agentdojo_plugin import (
    ProvGuardAgentDojoDefense,
    build_agentdojo_pipeline,
    build_manifest_from_runtime,
)
from provguard.eval.metrics import (
    ConfidenceInterval,
    SystemMetricsSummary,
    aggregate_system_metrics,
    mean_ci,
    percentile,
    wilson_ci,
)
from provguard.eval.runner import EvalRunConfig, EvalRunReport, EvaluationRunner
from provguard.eval.systems import (
    BaselineAgentSystem,
    EvalSystemProtocol,
    ProvGuardEvalSystem,
    SystemId,
    TaskOutcome,
    build_eval_system,
)
from provguard.eval.tables import (
    render_csv_table,
    render_format_coverage_markdown,
    render_latex_table,
    render_markdown_table,
)

__all__ = [
    "AttackCategory",
    "BaselineAgentSystem",
    "ConfidenceInterval",
    "EvalRunConfig",
    "EvalRunReport",
    "EvalSystemProtocol",
    "EvaluationRunner",
    "MMTaskCase",
    "ProvGuardAgentDojoDefense",
    "ProvGuardEvalSystem",
    "SystemId",
    "SystemMetricsSummary",
    "TaskOutcome",
    "aggregate_system_metrics",
    "build_agentdojo_mm_suite",
    "build_agentdojo_pipeline",
    "build_eval_system",
    "build_manifest_from_runtime",
    "mean_ci",
    "percentile",
    "render_csv_table",
    "render_format_coverage_markdown",
    "render_latex_table",
    "render_markdown_table",
    "wilson_ci",
]
