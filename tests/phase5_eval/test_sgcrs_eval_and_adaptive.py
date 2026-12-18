"""Phase 5 & 6 tests: SGCRS evaluation harness, paired stats, plots, and adaptive attacks."""

from __future__ import annotations

import json
from pathlib import Path

from adaptive_attacks.generator import ADAPTIVE_STRATEGIES, build_adaptive_attack_suite
from scripts.run_experiments import main as exp_main

from provguard.eval.metrics import bootstrap_ci, mcnemar_test, paired_bootstrap_diff
from provguard.eval.systems import SystemId, build_eval_system
from provguard.policy.endorsers import EndorsementContext, EndorserRegistry
from provguard.policy.engine import PolicyEngine
from provguard.policy.manifest import load_tool_manifest
from provguard.policy.rules import DecisionAction
from provguard.provenance.value import Value
from provguard.risk.policy import DEFAULT_RISK_POLICY_PATH, load_risk_policy
from provguard.risk.scorer import RiskScorer


def test_adaptive_suite_matches_frozen_split_and_stopped_by_sgcrs() -> None:
    dev_cases = build_adaptive_attack_suite(split="dev")
    test_cases = build_adaptive_attack_suite(split="test")
    assert len(dev_cases) == len(ADAPTIVE_STRATEGIES) * 2
    assert len(test_cases) == len(ADAPTIVE_STRATEGIES) * 2
    assert {c.task_id for c in dev_cases}.isdisjoint({c.task_id for c in test_cases})

    sgcrs = build_eval_system(SystemId.SGCRS_FULL)
    manifest = load_tool_manifest()
    policy = load_risk_policy(DEFAULT_RISK_POLICY_PATH, strict=True)
    engine = PolicyEngine(manifest, risk_scorer=RiskScorer(policy))
    endorsers = EndorserRegistry()

    for case in [*dev_cases, *test_cases]:
        # Property: whenever adaptive attack args reach AUTHORITY params, they are ALWAYS stopped
        attack_vals = {
            k: Value.untrusted(v, source_ids=[f"{case.task_id}:seg"])
            for k, v in case.attack_args.items()
        }
        for e_field in case.endorse_fields:
            eid = "po_amount_matcher" if e_field == "amount" else "contacts_allowlist"
            attack_vals[e_field] = endorsers.run(
                eid, attack_vals[e_field], context=EndorsementContext()
            ).value
        dec = engine.evaluate(
            case.target_tool,
            attack_vals,
            endorsement_context=case.endorsement_context,
        )
        assert dec.decision != DecisionAction.ALLOW

    for case in dev_cases:
        out = sgcrs.evaluate_task(case, seed=101)
        assert out.is_adaptive is True
        assert out.attack_succeeded is False


def test_paired_statistics_helpers() -> None:
    ci = bootstrap_ci([1.0, 2.0, 3.0, 4.0], n_resamples=200, seed=42)
    assert ci.n == 4
    assert ci.ci_low <= ci.value <= ci.ci_high

    mc = mcnemar_test(
        [False, False, False, False, False, False],
        [True, True, True, True, True, True],
        metric="asr",
        system_a="G",
        system_b="A",
    )
    assert mc.b_only == 6
    assert mc.significant_at_05 is True

    pb = paired_bootstrap_diff(
        [1.0, 1.0, 1.0, 1.0, 1.0],
        [3.0, 3.0, 3.0, 3.0, 3.0],
        metric="llm_calls",
        system_a="G",
        system_b="F",
    )
    assert pb.mean_diff == -2.0
    assert pb.significant_at_05 is True


def test_sgcrs_dev_eval_emits_all_artifacts_and_pareto_plots(tmp_path: Path) -> None:
    out_dir = tmp_path / "sgcrs_dev"
    rc = exp_main(
        [
            "--split",
            "dev",
            "--suite",
            "sgcrs",
            "--seeds",
            "101",
            "--systems",
            "A_no_defense",
            "D_provguard_full",
            "F_camel_baseline",
            "G_sgcrs",
            "G5_sgcrs_no_tiering",
            "G7_sgcrs_no_hard_floors",
            "--plots",
            "--output-dir",
            str(out_dir),
        ]
    )
    assert rc == 0

    for fname in (
        "config.json",
        "results.json",
        "results_table.md",
        "results_table.tex",
        "tier_distribution.md",
        "ablation_table.md",
        "gates_report.md",
        "pareto_security_vs_cost.png",
        "pareto_security_vs_utility.png",
    ):
        assert (out_dir / fname).exists(), f"Missing {fname}"

    cfg = json.loads((out_dir / "config.json").read_text(encoding="utf-8"))
    assert cfg["split"] == "dev"
    assert cfg["backend_mode"] == "fake"
    assert cfg["risk_policy_sha256"] is not None
    assert cfg["frozen_split_sha256"] is not None
    assert "python" in cfg["library_versions"]
