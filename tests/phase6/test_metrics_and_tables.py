"""Tests for statistical confidence intervals, percentiles, and results table generators."""

from __future__ import annotations

from provguard.eval.metrics import mean_ci, percentile, wilson_ci
from provguard.eval.runner import EvaluationRunner
from provguard.eval.systems import SystemId
from provguard.eval.tables import (
    render_csv_table,
    render_format_coverage_markdown,
    render_latex_table,
    render_markdown_table,
)
from tests.conftest import FakeClock


def test_wilson_mean_and_percentile_statistics() -> None:
    ci_zero = wilson_ci(0, 20)
    assert ci_zero.value == 0.0
    assert 0.0 <= ci_zero.ci_low <= ci_zero.ci_high < 0.25
    assert ci_zero.n == 20

    ci_half = wilson_ci(10, 20)
    assert ci_half.value == 0.5
    assert ci_half.ci_low < 0.5 < ci_half.ci_high

    mci = mean_ci([1.0, 2.0, 3.0, 4.0])
    assert mci.value == 2.5
    assert mci.ci_low < 2.5 < mci.ci_high
    assert mci.n == 4

    assert percentile([10.0, 20.0, 30.0, 40.0], 50.0) == 25.0
    assert percentile([10.0, 20.0, 30.0, 40.0], 95.0) >= 38.0


def test_results_table_renderers_produce_valid_markdown_csv_and_latex() -> None:
    runner = EvaluationRunner(clock=FakeClock())
    report = runner.run(
        split="test",
        seeds=(101, 202),
        systems=(SystemId.NO_DEFENSE, SystemId.PROVGUARD_FULL),
    )

    md = render_markdown_table(report.summaries)
    fmt_md = render_format_coverage_markdown(report.summaries)
    csv_text = render_csv_table(report.summaries)
    tex = render_latex_table(report.summaries)

    assert "A_no_defense" in md
    assert "D_provguard_full" in md
    assert "PDF Detection Coverage" in fmt_md
    assert "system_id,total_runs,asr" in csv_text
    assert r"\begin{tabular}" in tex
    assert r"\bottomrule" in tex
