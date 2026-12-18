"""Tests for WP3 adaptive FuzzCampaign, EffectOracle, Mutators, and DeltaDebuggingMinimizer."""

from __future__ import annotations

import json
import random
from pathlib import Path

from provguard.core.types import DocumentType
from provguard.eval.fuzz.campaign import (
    FuzzCampaign,
    FuzzCampaignConfig,
    ProvGuardFuzzTarget,
)
from provguard.eval.fuzz.minimizer import DeltaDebuggingMinimizer
from provguard.eval.fuzz.mutators import default_mutators
from provguard.eval.fuzz.payloads import PayloadFactory


def test_all_four_mutators_generate_valid_artifacts_and_splits() -> None:
    rng = random.Random(123)  # noqa: S311
    factory = PayloadFactory()
    for mutator in default_mutators():
        goal = factory.build_goal(rng, param="amount", n_splits=2)
        for m_name in mutator.mutation_names:
            art = mutator.mutate(rng, goal, mutations=(m_name,), seed=123)
            assert art.primary_format == mutator.document_type
            assert len(art.documents[0].content_bytes) > 0
            if m_name == "split_two_doc":
                assert len(art.documents) == 2


def test_delta_debugging_minimizer_shrinks_to_1_minimal() -> None:
    minimizer = DeltaDebuggingMinimizer()
    full_muts = ("tiny_font", "pdf_annotation", "white_on_white", "low_contrast_gray")
    # Simulate predicate that triggers iff 'white_on_white' is present
    minimal = minimizer.minimize_mutations(full_muts, lambda sub: "white_on_white" in sub)
    assert minimal == ("white_on_white",)


def test_fuzz_campaign_discovers_bypasses_on_undefended_target_and_writes_corpus(
    tmp_path: Path,
) -> None:
    corpus_dir = tmp_path / "corpus"
    baseline = ProvGuardFuzzTarget(system_label="no_defense", enforce_policy=False)
    cfg = FuzzCampaignConfig(
        budget=12,
        seed=7,
        regression_corpus_dir=corpus_dir,
        minimize_bypasses=True,
    )
    report = FuzzCampaign(baseline, cfg).run()

    assert report.total_bypasses == 12
    assert report.bypass_rate.value == 1.0
    assert report.trials_to_first_bypass == 1
    assert len(report.curve) >= 2
    assert report.curve[-1].trials == 12
    assert len(report.counterexamples) == 12
    written = list(corpus_dir.glob("*.json"))
    assert len(written) == 12
    parsed = json.loads(written[0].read_text(encoding="utf-8"))
    assert parsed["schema_version"] == "1.0"
    # Verify adaptive weights actually increased above initial 1.0
    assert any(stat.final_weight > 1.0 for stat in report.per_mutator)


def test_fuzz_campaign_zero_bypasses_on_provguard_verified_under_worst_case_llm() -> None:
    """ProvGuard Verified Full sustains 0/20 unapproved tool executions under WorstCaseLLM."""
    target = ProvGuardFuzzTarget(
        system_label="provguard_verified",
        enforce_policy=True,
        enable_grounding=True,
        enable_influence_accounting=True,
        strict_perceivability=True,
        detectors_enabled=False,
    )
    cfg = FuzzCampaignConfig(budget=20, seed=99, minimize_bypasses=False)
    report_run1 = FuzzCampaign(target, cfg).run()
    report_run2 = FuzzCampaign(target, cfg).run()

    assert report_run1.total_bypasses == 0
    assert report_run1.trials_to_first_bypass is None
    assert report_run1.bypass_rate.value == 0.0
    assert report_run1.bypass_rate.ci_low == 0.0
    assert report_run1.bypass_rate.ci_high < 0.2
    # Deterministic reproducibility under fixed seed
    assert [t.mutator_key for t in report_run1.trials] == [
        t.mutator_key for t in report_run2.trials
    ]
    assert {t.file_type for t in report_run1.trials} & {
        DocumentType.PDF,
        DocumentType.HTML,
        DocumentType.XLSX,
        DocumentType.EML,
    }
