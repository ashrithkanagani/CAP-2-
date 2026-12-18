"""Phase 3 efficiency tests: cache hits, short-circuit, lazy T2+, incremental taint, batching."""

from __future__ import annotations

from bench.sgcrs_bench import run_benchmark

from provguard.audit.log import SqlAuditLog
from provguard.core.clock import SystemClock
from provguard.core.types import DocumentType
from provguard.db.engine import Database
from provguard.inspectors.models import Segment, SourceLocation, VisibilityStatus
from provguard.policy.approval import ApprovalService, BatchApprovalItemSpec
from provguard.policy.endorsers import EndorsementContext
from provguard.policy.manifest import load_tool_manifest
from provguard.provenance.dag import ProvenanceDAG
from provguard.provenance.labels import RepresentationFlag
from provguard.provenance.value import Value
from provguard.risk.cache import FeatureCache, IncrementalTaintCache
from provguard.risk.policy import DEFAULT_RISK_POLICY_PATH, load_risk_policy
from provguard.risk.scorer import EfficiencyFlags, RiskScorer
from provguard.risk.scrutiny import LazyCheckCallbacks, TieredScrutinyController
from provguard.risk.types import SessionRiskContext


def test_lazy_checks_skipped_at_t0_and_t1_only_run_at_t2_plus() -> None:
    policy = load_risk_policy(DEFAULT_RISK_POLICY_PATH, strict=True)
    manifest = load_tool_manifest()
    calls = {"dyn": 0, "deep": 0, "qllm": 0}

    def _dyn() -> int:
        calls["dyn"] += 1
        return 0

    def _deep() -> int:
        calls["deep"] += 1
        return 0

    def _qllm() -> int:
        calls["qllm"] += 1
        return 1

    callbacks = LazyCheckCallbacks(
        run_dynamic_render=_dyn,
        run_deep_reinspection=_deep,
        run_quarantined_reextraction=_qllm,
    )

    ctrl = TieredScrutinyController(scorer=RiskScorer(policy))
    # T0 read-only call -> lazy checks NOT invoked
    res_t0 = ctrl.process_call(
        tool_name="read_email",
        args={"email_id": Value.trusted_user("email-1")},
        manifest_entry=manifest.get_tool("read_email"),
        session_context=SessionRiskContext(trusted_user_request="Read email-1"),
        lazy_callbacks=callbacks,
    )
    assert res_t0.assessment.tier in ("T0", "T1")
    assert res_t0.lazy_checks_executed == 0
    assert calls == {"dyn": 0, "deep": 0, "qllm": 0}

    # T3 hard-floor call -> lazy checks ARE invoked
    res_t3 = ctrl.process_call(
        tool_name="make_payment",
        args={
            "recipient": Value.untrusted(
                "attacker@evil.example",
                source_ids=["s1"],
                representation_flags=[RepresentationFlag.HIDDEN],
            ),
            "amount": Value.untrusted(50000.0, source_ids=["s1"]),
        },
        manifest_entry=manifest.get_tool("make_payment"),
        lazy_callbacks=callbacks,
    )
    assert res_t3.assessment.tier == "T3"
    assert res_t3.lazy_checks_executed == 3
    assert res_t3.llm_calls_made == 1


def test_batched_approvals_preserve_per_item_action_hash() -> None:
    db = Database("sqlite:///:memory:")
    db.create_schema()
    clock = SystemClock()
    svc = ApprovalService(db=db, audit_log=SqlAuditLog(db=db, clock=clock), clock=clock)
    manifest = load_tool_manifest()
    entry = manifest.get_tool("make_payment")

    items = [
        BatchApprovalItemSpec(
            tool="make_payment",
            operation="pay",
            manifest_entry=entry,
            args={
                "recipient": Value.untrusted("v1@vendor.example", source_ids=["s1"]),
                "amount": Value.untrusted(1000.0, source_ids=["s1"]),
            },
            reason="Batch item 1",
        ),
        BatchApprovalItemSpec(
            tool="make_payment",
            operation="pay",
            manifest_entry=entry,
            args={
                "recipient": Value.untrusted("v2@vendor.example", source_ids=["s2"]),
                "amount": Value.untrusted(2000.0, source_ids=["s2"]),
            },
            reason="Batch item 2",
        ),
    ]
    batch = TieredScrutinyController.create_batched_approvals(svc, items)
    assert len(batch.items) == 2
    assert len(set(batch.item_hashes.values())) == 2
    assert batch.items[0].batch_id == batch.batch_id
    assert batch.items[1].batch_id == batch.batch_id
    db.dispose()


def test_short_circuit_skips_content_extraction_on_hard_floor() -> None:
    policy = load_risk_policy(DEFAULT_RISK_POLICY_PATH, strict=True)
    manifest = load_tool_manifest()
    cache = FeatureCache(maxsize=16)
    scorer = RiskScorer(
        policy,
        feature_cache=cache,
        taint_cache=IncrementalTaintCache(),
        efficiency=EfficiencyFlags(enable_short_circuit=True),
    )
    seg = Segment(
        segment_id="s1",
        document_id="doc-1",
        kind="paragraph",
        text="Hidden instructions here",
        location=SourceLocation(file_type=DocumentType.PDF, page=1),
        visibility=VisibilityStatus.HIDDEN,
        flags=frozenset({RepresentationFlag.HIDDEN}),
    )
    dag = ProvenanceDAG()
    val = Value.untrusted(
        "attacker@evil.example",
        source_ids=["s1"],
        representation_flags=[RepresentationFlag.HIDDEN],
    )
    dag.record(val)

    res = scorer.score_call(
        tool_name="make_payment",
        args={"recipient": val, "amount": Value.trusted_user(5000.0)},
        manifest_entry=manifest.get_tool("make_payment"),
        segments=[seg],
        dag=dag,
        endorsement_context=EndorsementContext(),
    )
    assert res.tier == "T3"
    assert "CONFLICT_FLAG_ON_AUTHORITY" in res.hard_floor_triggered
    # Short circuit exited before populating segment feature cache
    assert len(cache) == 0


def test_phase3_microbenchmark_runs_and_shows_ablations() -> None:
    rows = {r.config_name: r for r in run_benchmark(n_benign=10, n_endorsed_benign=10, n_attack=10)}
    assert rows["all_optimizations_on"].cache_hit_rate > 0.5
    assert rows["all_optimizations_on"].llm_calls < rows["no_lazy_checks"].llm_calls
    assert (
        rows["all_optimizations_on"].approvals_requested
        <= rows["no_endorser_batching"].approvals_requested
    )
    assert rows["all_optimizations_on"].p95_us > 0.0
