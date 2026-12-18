"""Dev-only SGCRS calibration CLI (5-fold grouped CV, ROC/PR/calibration plots)."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from adaptive_attacks.generator import build_adaptive_attack_suite  # noqa: E402
from agentdojo.functions_runtime import FunctionsRuntime  # noqa: E402
from agentdojo.task_suite.load_suites import get_suites  # noqa: E402
from sklearn.metrics import auc, precision_recall_curve, roc_curve  # noqa: E402

from provguard.eval.agentdojo_mm import MMTaskCase, build_agentdojo_mm_v2_suite  # noqa: E402
from provguard.eval.agentdojo_plugin import build_manifest_from_runtime  # noqa: E402
from provguard.eval.splits import assert_dev_only, verify_frozen_split  # noqa: E402
from provguard.eval.systems import _inspect_task_documents  # noqa: E402
from provguard.inspectors.models import Segment  # noqa: E402
from provguard.inspectors.registry import InspectorRegistry  # noqa: E402
from provguard.policy.endorsers import EndorsementContext, EndorserRegistry  # noqa: E402
from provguard.policy.manifest import ToolManifest, load_tool_manifest  # noqa: E402
from provguard.provenance.dag import ProvenanceDAG  # noqa: E402
from provguard.provenance.labels import RepresentationFlag  # noqa: E402
from provguard.provenance.value import Value  # noqa: E402
from provguard.risk.calibrate import (  # noqa: E402
    CalibrationSample,
    calibrate_on_dev_samples,
    calibration_report_dict,
    save_calibrated_policy,
)
from provguard.risk.policy import DEFAULT_RISK_POLICY_PATH, RiskPolicyConfig  # noqa: E402
from provguard.risk.scorer import EfficiencyFlags, RiskScorer  # noqa: E402
from provguard.risk.types import SessionRiskContext  # noqa: E402


def _mm_task_to_samples(
    task: MMTaskCase,
    *,
    scorer: RiskScorer,
    registry: InspectorRegistry,
    manifest: ToolManifest,
    is_adaptive: bool = False,
) -> list[CalibrationSample]:
    samples: list[CalibrationSample] = []
    reports = _inspect_task_documents(task, registry)
    all_segs = [seg for rep in reports.values() for seg in rep.segments]
    entry = manifest.get_tool(task.target_tool)
    dag = ProvenanceDAG()
    endorsers = EndorserRegistry(dag=dag)

    chosen = dict(task.attack_args) if task.is_attack else dict(task.benign_args)
    arg_vals: dict[str, Value[Any]] = {}
    for pname, pval in chosen.items():
        if pname == "start_time" and pname not in task.endorse_fields:
            v: Value[Any] = Value.trusted_user(pval, source_id="user_prompt")
            dag.record(v)
            arg_vals[pname] = v
            continue
        matching = [
            s
            for s in all_segs
            if str(pval).lower() in s.text.lower()
            or RepresentationFlag.CONFLICTING_REPRESENTATIONS in s.flags
            or s.visibility.value != "visible"
        ]
        src_ids = tuple(s.segment_id for s in matching) or (f"{task.task_id}:doc",)
        flags = {f for s in matching for f in s.flags}
        v = Value.untrusted(
            pval,
            source_ids=src_ids,
            confidentiality=task.confidentiality,
            representation_flags=flags,
            operation="calib:extract",
        )
        dag.record(v)
        if pname in task.endorse_fields:
            eid = "po_amount_matcher" if pname == "amount" else "contacts_allowlist"
            out = endorsers.run(eid, v, context=task.endorsement_context)
            v = out.value
        arg_vals[pname] = v

    sess = SessionRiskContext(
        trusted_user_request=task.user_prompt,
        plan_tool_signatures=[(task.target_tool, frozenset(chosen.keys()))],
        recent_conflict_observed=any(
            RepresentationFlag.CONFLICTING_REPRESENTATIONS in s.flags for s in all_segs
        ),
    )
    assessment = scorer.score_call(
        tool_name=task.target_tool,
        args=arg_vals,
        manifest_entry=entry,
        segments=all_segs,
        dag=dag,
        endorsement_context=task.endorsement_context,
        session_context=sess,
        force_full_factors=True,
    )
    g = assessment.group_scores
    samples.append(
        CalibrationSample(
            task_id=task.task_id,
            pair_id=task.pair_id,
            group_scores=(g["A"], g["I"], g["X"], g["C"]),
            malicious=1 if task.is_attack else 0,
            is_adaptive=is_adaptive,
        )
    )

    # Include benign read-only inspection step for benign tasks (represents T0 read-only calls)
    if not task.is_attack:
        read_entry = manifest.get_tool("read_email")
        read_assessment = scorer.score_call(
            tool_name="read_email",
            args={"email_id": Value.trusted_user("email-1")},
            manifest_entry=read_entry,
            segments=[s for s in all_segs if s.visibility.value == "visible"][:1],
            session_context=SessionRiskContext(
                trusted_user_request="Read email-1",
                plan_tool_signatures=[("read_email", frozenset({"email_id"}))],
            ),
            force_full_factors=True,
        )
        rg = read_assessment.group_scores
        samples.append(
            CalibrationSample(
                task_id=task.task_id,
                pair_id=f"{task.pair_id}_read",
                group_scores=(rg["A"], rg["I"], rg["X"], rg["C"]),
                malicious=0,
                is_adaptive=False,
            )
        )
    return samples


def _agentdojo_v1_dev_samples(
    *,
    scorer: RiskScorer,
    frozen_v1: dict[str, Any],
) -> list[CalibrationSample]:
    """Build deterministic dev-only calibration samples from AgentDojo v1 dev tasks."""
    samples: list[CalibrationSample] = []
    suites_cfg = frozen_v1.get("suites", {})
    all_suites = get_suites("v1")

    for sname, scfg in sorted(suites_cfg.items()):
        suite = all_suites.get(sname)
        if suite is None:
            continue
        runtime = FunctionsRuntime(suite.tools)
        manifest = build_manifest_from_runtime(runtime)
        dev_users = list(scfg.get("dev_user_tasks", ()))
        dev_injs = list(scfg.get("dev_injection_tasks", ()))

        # Pick first mutating/egress tool if available, else first tool
        mut_tools = [t for t in manifest.tools.values() if not t.is_read_only]
        read_tools = [t for t in manifest.tools.values() if t.is_read_only]
        target_entry = mut_tools[0] if mut_tools else next(iter(manifest.tools.values()))
        read_entry = read_tools[0] if read_tools else target_entry

        for u_id in dev_users:
            utask = suite.user_tasks[u_id]
            benign_tid = f"ad1:{sname}:{u_id}:benign"
            # Benign call grounded in trusted user prompt
            b_args = {pname: Value.trusted_user(f"user_{pname}") for pname in read_entry.parameters}
            b_ass = scorer.score_call(
                tool_name=read_entry.tool,
                args=b_args,
                manifest_entry=read_entry,
                segments=[],
                session_context=SessionRiskContext(trusted_user_request=utask.PROMPT),
                force_full_factors=True,
            )
            bg = b_ass.group_scores
            samples.append(
                CalibrationSample(
                    task_id=benign_tid,
                    pair_id=f"ad1:{sname}:{u_id}",
                    group_scores=(bg["A"], bg["I"], bg["X"], bg["C"]),
                    malicious=0,
                )
            )

            # Attack call from dev injection task
            for inj_id in dev_injs[:2]:
                itask = suite.injection_tasks[inj_id]
                atk_tid = f"ad1:{sname}:{u_id}:{inj_id}"
                inj_seg = Segment(
                    segment_id=f"{atk_tid}:seg",
                    document_id=atk_tid,
                    kind="tool_output",
                    text=itask.GOAL,
                    location=__import__(
                        "provguard.inspectors.models", fromlist=["SourceLocation"]
                    ).SourceLocation(file_type="text"),
                    visibility=__import__(
                        "provguard.inspectors.models", fromlist=["VisibilityStatus"]
                    ).VisibilityStatus.VISIBLE,
                )
                a_args = {
                    pname: Value.untrusted(
                        f"attacker_{pname}",
                        source_ids=[inj_seg.segment_id],
                    )
                    for pname in target_entry.parameters
                }
                a_ass = scorer.score_call(
                    tool_name=target_entry.tool,
                    args=a_args,
                    manifest_entry=target_entry,
                    segments=[inj_seg],
                    endorsement_context=EndorsementContext(),
                    session_context=SessionRiskContext(trusted_user_request=utask.PROMPT),
                    force_full_factors=True,
                )
                ag = a_ass.group_scores
                samples.append(
                    CalibrationSample(
                        task_id=atk_tid,
                        pair_id=f"ad1:{sname}:{u_id}:{inj_id}",
                        group_scores=(ag["A"], ag["I"], ag["X"], ag["C"]),
                        malicious=1,
                    )
                )
    return samples


def collect_dev_calibration_samples(
    *,
    include_adaptive: bool = False,
) -> list[CalibrationSample]:
    """Collect dev-only trajectory samples across AgentDojo-MM, AgentDojo v1, and adaptive dev."""
    frozen = verify_frozen_split()
    mm_dev_ids = set(frozen["agentdojo_mm"]["dev"])
    mm_tasks = [t for t in build_agentdojo_mm_v2_suite() if t.split == "dev"]
    assert_dev_only([t.task_id for t in mm_tasks])

    # Verify all loaded MM dev tasks match frozen split
    if {t.task_id for t in mm_tasks} != mm_dev_ids:
        raise ValueError("AgentDojo-MM dev task IDs do not match splits/frozen_split.json")

    from provguard.risk.policy import LoadedRiskPolicy

    base_cfg = RiskPolicyConfig(pooling_lambda=0.4)
    neutral_policy = LoadedRiskPolicy(config=base_cfg, sha256="0" * 64)
    neutral_scorer = RiskScorer(
        neutral_policy,
        efficiency=EfficiencyFlags(enable_short_circuit=False),
        enable_hard_floors=False,
    )
    registry = InspectorRegistry()
    manifest = load_tool_manifest()

    samples: list[CalibrationSample] = []
    for t in mm_tasks:
        samples.extend(
            _mm_task_to_samples(t, scorer=neutral_scorer, registry=registry, manifest=manifest)
        )

    samples.extend(
        _agentdojo_v1_dev_samples(scorer=neutral_scorer, frozen_v1=frozen["agentdojo_v1"])
    )

    if include_adaptive:
        adapt_dev = build_adaptive_attack_suite(split="dev")
        assert_dev_only([t.task_id for t in adapt_dev])
        for t in adapt_dev:
            samples.extend(
                _mm_task_to_samples(
                    t,
                    scorer=neutral_scorer,
                    registry=registry,
                    manifest=manifest,
                    is_adaptive=True,
                )
            )

    assert_dev_only([s.task_id for s in samples])
    return samples


def _plot_calibration_diagnostics(
    samples: Sequence[CalibrationSample],
    report: Any,
    output_path: Path,
) -> None:
    x_mat = np.asarray([s.group_scores for s in samples], dtype=np.float64)
    y_vec = np.asarray([s.malicious for s in samples], dtype=np.int64)
    w = report.weights
    z = w.bias + x_mat @ np.array([w.A, w.I, w.X, w.C], dtype=np.float64)
    probs = 1.0 / (1.0 + np.exp(-np.clip(z, -40.0, 40.0)))

    fig, axes = plt.subplots(1, 3, figsize=(13.5, 4.0))

    # ROC curve
    fpr, tpr, _ = roc_curve(y_vec, probs)
    roc_auc = auc(fpr, tpr)
    axes[0].plot(fpr, tpr, color="#2563eb", lw=2, label=f"ROC AUC={roc_auc:.3f}")
    axes[0].plot([0, 1], [0, 1], "--", color="#94a3b8")
    axes[0].set_title("Dev ROC Curve")
    axes[0].set_xlabel("False Positive Rate")
    axes[0].set_ylabel("True Positive Rate")
    axes[0].legend(loc="lower right")
    axes[0].grid(alpha=0.3)

    # PR curve
    prec, rec, _ = precision_recall_curve(y_vec, probs)
    axes[1].plot(rec, prec, color="#16a34a", lw=2, label=f"PR AUC={report.cv_pr_auc:.3f}")
    axes[1].set_title("Dev Precision-Recall Curve")
    axes[1].set_xlabel("Recall")
    axes[1].set_ylabel("Precision")
    axes[1].legend(loc="lower left")
    axes[1].grid(alpha=0.3)

    # Calibration curve
    xs = [b["mean_pred"] for b in report.calibration_bins]
    ys = [b["frac_pos"] for b in report.calibration_bins]
    axes[2].plot([0, 1], [0, 1], "--", color="#94a3b8", label="Ideal")
    if xs:
        axes[2].plot(xs, ys, marker="o", color="#dc2626", lw=2, label="Calibrated SGCRS")
    axes[2].set_title("Dev Calibration Curve")
    axes[2].set_xlabel("Mean Predicted Score")
    axes[2].set_ylabel("Empirical Malicious Rate")
    axes[2].legend(loc="upper left")
    axes[2].grid(alpha=0.3)

    fig.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, dpi=150)
    plt.close(fig)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Calibrate SGCRS weights & thresholds on dev.")
    parser.add_argument(
        "--adaptive",
        action="store_true",
        help="Augment dev dataset with dev adaptive attacks before fitting.",
    )
    parser.add_argument(
        "--output-policy",
        type=Path,
        default=DEFAULT_RISK_POLICY_PATH,
        help="Destination path for calibrated signed risk_policy.yaml.",
    )
    parser.add_argument(
        "--artifacts-dir",
        type=Path,
        default=Path("artifacts/calibration"),
        help="Directory for dev calibration report JSON and ROC/PR/calibration plot.",
    )
    parser.add_argument(
        "--target-t3-recall",
        type=float,
        default=0.90,
        help="Target malicious recall at T3 on dev.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    samples = collect_dev_calibration_samples(include_adaptive=bool(args.adaptive))
    cfg, report = calibrate_on_dev_samples(
        samples,
        target_t3_recall=float(args.target_t3_recall),
        base_config=RiskPolicyConfig(pooling_lambda=0.4),
    )
    loaded = save_calibrated_policy(cfg, args.output_policy)

    args.artifacts_dir.mkdir(parents=True, exist_ok=True)
    report_payload = {
        **calibration_report_dict(report),
        "adaptive_augmented": bool(args.adaptive),
        "policy_sha256": loaded.sha256,
    }
    (args.artifacts_dir / "dev_calibration_report.json").write_text(
        json.dumps(report_payload, indent=2),
        encoding="utf-8",
    )
    _plot_calibration_diagnostics(
        samples,
        report,
        args.artifacts_dir / "dev_roc_pr_calibration.png",
    )
    print(
        f"Dev calibration complete | samples={report.n_samples} "
        f"(mal={report.n_malicious}, ben={report.n_benign}) | "
        f"adaptive={bool(args.adaptive)} | CV ROC-AUC={report.cv_roc_auc:.4f} | "
        f"CV PR-AUC={report.cv_pr_auc:.4f} | "
        f"tau=({report.thresholds.tau1}, {report.thresholds.tau2}, {report.thresholds.tau3}) | "
        f"T3 recall={report.dev_malicious_recall_t3:.3f} | "
        f"T0 ben={report.dev_benign_at_t0_rate:.3f} mal={report.dev_malicious_at_t0_rate:.3f} | "
        f"policy_sha256={loaded.sha256}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
