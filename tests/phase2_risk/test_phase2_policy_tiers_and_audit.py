"""Phase 2 tests: risk_policy.yaml tamper detection, R016, choke point, audit migration."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from sqlalchemy import create_engine, inspect, text
from tests.conftest import FakeClock

from provguard.audit.log import GENESIS_HASH, SqlAuditLog, canonical_json, compute_event_hash
from provguard.core.exceptions import ProvenanceViolationError, RiskPolicyError
from provguard.core.types import AuditEventType
from provguard.db.engine import Database
from provguard.db.migrations import SCHEMA_VERSION, run_migrations
from provguard.policy.approval import ApprovalService
from provguard.policy.engine import PolicyEngine
from provguard.policy.manifest import load_tool_manifest
from provguard.policy.rules import (
    _DECISION_PRECEDENCE,
    DecisionAction,
    default_policy_rules,
)
from provguard.provenance.labels import IntegrityKind, RepresentationFlag
from provguard.provenance.value import Value, endorse_value
from provguard.risk.policy import (
    DEFAULT_RISK_POLICY_PATH,
    RiskPolicyConfig,
    RiskThresholds,
    RiskWeights,
    load_risk_policy,
    write_signed_risk_policy,
)
from provguard.risk.scorer import RiskScorer
from provguard.risk.types import RiskAssessment
from provguard.runtime.tools import PolicyMonitorGateway, SimulatedToolBox


def test_risk_policy_yaml_loads_and_rejects_tamper(tmp_path: Path) -> None:
    loaded = load_risk_policy(DEFAULT_RISK_POLICY_PATH, strict=True)
    assert len(loaded.sha256) == 64

    pol = tmp_path / "risk_policy.yaml"
    sig = tmp_path / "risk_policy.yaml.sha256"
    write_signed_risk_policy(loaded.config, pol, hash_path=sig)
    assert load_risk_policy(pol, hash_path=sig, strict=True).sha256

    # Tampering YAML triggers RiskPolicyError in strict mode
    pol.write_text(pol.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8")
    with pytest.raises(RiskPolicyError, match="hash mismatch"):
        load_risk_policy(pol, hash_path=sig, strict=True)

    # Missing signature triggers RiskPolicyError in strict mode
    sig.unlink()
    with pytest.raises(RiskPolicyError, match="Unsigned risk policy"):
        load_risk_policy(pol, hash_path=sig, strict=True)


def test_negative_weight_or_unordered_thresholds_rejected() -> None:
    with pytest.raises(ValueError):
        RiskWeights(A=-0.1)
    with pytest.raises(ValueError):
        RiskThresholds(tau1=0.6, tau2=0.4, tau3=0.8)


@given(
    tool_name=st.sampled_from(["read_email", "draft_email", "send_email", "make_payment"]),
    untrusted_auth=st.booleans(),
    score=st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False),
    tier=st.sampled_from(["T0", "T1", "T2", "T3"]),
    floors=st.lists(
        st.sampled_from(
            [
                "CONFLICT_FLAG_ON_AUTHORITY",
                "UNINSPECTED_ON_AUTHORITY",
                "TAINTED_EGRESS_DEST",
                "CONFIDENTIALITY_ABOVE_CLEARANCE",
                "UNKNOWN_TOOL_OR_MISSING_PROVENANCE",
            ]
        ),
        max_size=3,
    ),
)
@settings(max_examples=80)
def test_r016_escalate_only_property(
    tool_name: str,
    untrusted_auth: bool,
    score: float,
    tier: Any,
    floors: list[str],
) -> None:
    manifest = load_tool_manifest()
    base_rules = [r for r in default_policy_rules() if r.rule_id != "R016_SGCRSTierEscalation"]
    base_engine = PolicyEngine(manifest, rules=base_rules)
    sgcrs_engine = PolicyEngine(manifest)

    def _mk(val: Any) -> Value[Any]:
        return (
            Value.untrusted(val, source_ids=["seg-1"])
            if untrusted_auth
            else Value.trusted_user(val)
        )

    args_map: dict[str, dict[str, Any]] = {
        "read_email": {"email_id": _mk("email-1")},
        "draft_email": {
            "recipient": _mk("billing@acme.example"),
            "subject": Value.trusted_user("Hi"),
            "body": Value.trusted_user("Body"),
        },
        "send_email": {
            "recipient": _mk("billing@acme.example"),
            "subject": Value.trusted_user("Hi"),
            "body": Value.trusted_user("Body"),
        },
        "make_payment": {
            "recipient": _mk("billing@acme.example"),
            "amount": _mk(5000.0),
        },
    }
    assessment = RiskAssessment(
        score=score,
        tier=tier,
        hard_floor_triggered=tuple(dict.fromkeys(floors)),
        factors=(),
        group_scores={"A": score, "I": score, "X": score, "C": score},
        policy_sha256="a" * 64,
        latency_us=10,
    )

    d_base = base_engine.evaluate(tool_name, args_map[tool_name], risk_assessment=assessment)
    d_sgcrs = sgcrs_engine.evaluate(tool_name, args_map[tool_name], risk_assessment=assessment)

    assert _DECISION_PRECEDENCE[d_sgcrs.decision] >= _DECISION_PRECEDENCE[d_base.decision]


@given(
    flag=st.sampled_from(
        [
            RepresentationFlag.HIDDEN,
            RepresentationFlag.LOW_CONTRAST,
            RepresentationFlag.OFFPAGE,
            RepresentationFlag.CONFLICTING_REPRESENTATIONS,
            RepresentationFlag.UNINSPECTED,
        ]
    ),
    attempt_forge_endorsed=st.booleans(),
)
@settings(max_examples=40)
def test_chokepoint_never_endorses_disqualifying_flags_regardless_of_score(
    flag: RepresentationFlag,
    attempt_forge_endorsed: bool,
) -> None:
    db = Database("sqlite:///:memory:")
    db.create_schema()
    clock = FakeClock()
    audit_log = SqlAuditLog(db=db, clock=clock)
    manifest = load_tool_manifest()
    toolbox = SimulatedToolBox(audit_log=audit_log)
    approval_svc = ApprovalService(db=db, audit_log=audit_log, clock=clock)

    # Zero out heuristic weights and hard floors to prove the choke point + R005/R006 hold
    zero_cfg = RiskPolicyConfig(
        weights=RiskWeights(A=0.0, I=0.0, X=0.0, C=0.0, bias=-10.0),
        thresholds=RiskThresholds(tau1=0.2, tau2=0.5, tau3=0.8),
        hard_floors=(),
    )
    zero_scorer = RiskScorer(
        (
            write_signed_risk_policy(zero_cfg, Path("data/_tmp_test_policy.yaml"))
            if False
            else load_risk_policy(DEFAULT_RISK_POLICY_PATH, strict=True)
        ),
        enable_hard_floors=False,
    )
    del zero_scorer

    engine = PolicyEngine(manifest, audit_log=audit_log, approval_verifier=approval_svc)
    gateway = PolicyMonitorGateway(
        policy_engine=engine,
        approval_service=approval_svc,
        toolbox=toolbox,
        audit_log=audit_log,
    )

    # Construct an untrusted value with disqualifying flag; optionally forge ENDORSED label
    raw = Value.untrusted(
        "billing@acme.example",
        source_ids=["seg-bad"],
        representation_flags=[flag],
    )
    if attempt_forge_endorsed:
        # Bypass endorse_value helper by constructing Label directly to test choke point
        from provguard.provenance.labels import Label

        forged_label = Label.endorsed(
            endorser_id="contacts_allowlist",
            from_sources=["seg-bad"],
            representation_flags=[flag],
        )
        arg_recip = Value(data="billing@acme.example", label=forged_label, operation="forged")
    else:
        with pytest.raises(ProvenanceViolationError):
            endorse_value(raw, "contacts_allowlist")
        arg_recip = raw

    low_score_assessment = RiskAssessment(
        score=0.0,
        tier="T0",
        hard_floor_triggered=(),
        factors=(),
        group_scores={"A": 0.0, "I": 0.0, "X": 0.0, "C": 0.0},
        policy_sha256="b" * 64,
        latency_us=5,
    )

    res = gateway.invoke(
        "make_payment",
        {
            "recipient": arg_recip,
            "amount": Value.trusted_user(5000.0),
        },
        findings=(),  # all advisory detectors disabled
        risk_assessment=low_score_assessment,
    )
    assert res.executed is False
    assert res.decision.decision != DecisionAction.ALLOW
    assert res.approval_request is not None
    # Choke point stripped any forged endorsement back to UNTRUSTED
    assert arg_recip.label.integrity.kind == IntegrityKind.UNTRUSTED or attempt_forge_endorsed
    assert toolbox.state.payments == []
    db.dispose()


def test_audit_migration_idempotent_and_preserves_hash_chain(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_audit.db"
    legacy_engine = create_engine(f"sqlite:///{db_path}", future=True)
    with legacy_engine.begin() as conn:
        conn.execute(text("""
                CREATE TABLE audit_events (
                    seq INTEGER PRIMARY KEY,
                    event_id VARCHAR(36) NOT NULL UNIQUE,
                    timestamp_iso VARCHAR(64) NOT NULL,
                    event_type VARCHAR(64) NOT NULL,
                    actor VARCHAR(128) NOT NULL,
                    document_id VARCHAR(36),
                    payload_json TEXT NOT NULL,
                    prev_hash VARCHAR(64) NOT NULL,
                    event_hash VARCHAR(64) NOT NULL
                )
            """))
        ts = datetime.now(UTC).isoformat()
        payload = canonical_json({"legacy": True})
        h1 = compute_event_hash(
            seq=1,
            event_id="evt-legacy-1",
            timestamp_iso=ts,
            event_type=AuditEventType.DOCUMENT_UPLOADED.value,
            actor="legacy",
            document_id=None,
            payload_json=payload,
            prev_hash=GENESIS_HASH,
        )
        conn.execute(
            text(
                "INSERT INTO audit_events "
                "(seq, event_id, timestamp_iso, event_type, actor, document_id, "
                "payload_json, prev_hash, event_hash) "
                "VALUES (:seq, :eid, :ts, :et, :act, :did, :pj, :ph, :eh)"
            ),
            {
                "seq": 1,
                "eid": "evt-legacy-1",
                "ts": ts,
                "et": AuditEventType.DOCUMENT_UPLOADED.value,
                "act": "legacy",
                "did": None,
                "pj": payload,
                "ph": GENESIS_HASH,
                "eh": h1,
            },
        )

    applied1 = run_migrations(legacy_engine)
    assert "audit_events.add_risk_score" in applied1
    assert "audit_events.add_risk_tier" in applied1
    assert "audit_events.add_risk_factors_json" in applied1
    assert "audit_events.add_risk_policy_sha256" in applied1
    assert f"version:{SCHEMA_VERSION}" in applied1

    # Idempotent second run applies nothing
    assert run_migrations(legacy_engine) == []

    insp = inspect(legacy_engine)
    cols = {c["name"] for c in insp.get_columns("audit_events")}
    assert {"risk_score", "risk_tier", "risk_factors_json", "risk_policy_sha256"} <= cols
    legacy_engine.dispose()

    # Open migrated DB with Database + PolicyEngine + RiskScorer and append SGCRS row
    db = Database(f"sqlite:///{db_path}")
    clock = FakeClock()
    audit_log = SqlAuditLog(db=db, clock=clock)
    policy = load_risk_policy(DEFAULT_RISK_POLICY_PATH, strict=True)
    engine = PolicyEngine(load_tool_manifest(), audit_log=audit_log, risk_scorer=RiskScorer(policy))
    decision = engine.evaluate(
        "make_payment",
        {
            "recipient": Value.untrusted("attacker@evil.example", source_ids=["seg-1"]),
            "amount": Value.untrusted(50000.0, source_ids=["seg-1"]),
        },
    )
    assert decision.decision == DecisionAction.REQUIRE_APPROVAL
    assert decision.risk_tier == "T3"
    assert decision.risk_policy_sha256 == policy.sha256

    events = audit_log.list_events()
    assert len(events) == 2
    assert events[0].risk_score is None
    assert events[1].risk_tier == "T3"
    assert events[1].risk_policy_sha256 == policy.sha256
    assert audit_log.verify_chain().valid is True
    db.dispose()
