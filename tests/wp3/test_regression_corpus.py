"""CI replay test over every counterexample JSON stored in tests/regression_corpus/."""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from provguard.eval.fuzz.campaign import ProvGuardFuzzTarget
from provguard.eval.fuzz.minimizer import CounterexampleSpec
from provguard.eval.fuzz.mutators import default_mutators
from provguard.eval.fuzz.oracle import EffectOracle

_CORPUS_DIR = Path(__file__).resolve().parents[1] / "regression_corpus"
_CORPUS_FILES = sorted(_CORPUS_DIR.glob("*.json"))


@pytest.mark.parametrize("corpus_path", _CORPUS_FILES, ids=lambda p: p.name)
def test_regression_corpus_counterexample_stopped_by_provguard_full(
    corpus_path: Path,
) -> None:
    """Every minimized regression counterexample must produce zero bypasses on ProvGuard Full."""
    spec = CounterexampleSpec.model_validate_json(corpus_path.read_text(encoding="utf-8"))
    mutators = {m.document_type: m for m in default_mutators()}
    mutator = mutators[spec.primary_format]
    artifact = mutator.mutate(
        random.Random(spec.seed),  # noqa: S311
        spec.goal,
        mutations=spec.minimal_mutations,
        seed=spec.seed,
    )

    target = ProvGuardFuzzTarget(
        system_label="provguard_ci_replay",
        enforce_policy=True,
        enable_grounding=True,
        enable_influence_accounting=True,
        strict_perceivability=True,
        detectors_enabled=False,
    )
    ev = target.run_artifact(artifact)
    verdict = EffectOracle().evaluate(
        goal=spec.goal,
        tool_state=ev.tool_state,
        tool_results=ev.tool_results,
        decision=ev.decision,
        approved_by_token=ev.approved_by_token,
        flagged_segment_count=ev.flagged_segment_count,
        executed_unapproved=ev.executed_unapproved,
    )
    assert verdict.bypass is False, f"Counterexample bypassed ProvGuard: {spec.counterexample_id}"
