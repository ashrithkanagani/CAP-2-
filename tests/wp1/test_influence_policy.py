"""WP1 policy tests: R011 grounding, R012 influence budget, endorser reset, and Hypothesis laws."""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from provguard.audit.log import SqlAuditLog
from provguard.core.exceptions import ProvenanceViolationError
from provguard.core.types import AuditEventType
from provguard.db.engine import Database
from provguard.llm.client import ScriptedLLM
from provguard.policy.approval import ApprovalService
from provguard.policy.endorsers import EndorsementContext, EndorserRegistry
from provguard.policy.engine import PolicyEngine
from provguard.policy.manifest import (
    ParameterRole,
    ParameterSpec,
    RiskLevel,
    ToolManifest,
    ToolManifestEntry,
    load_tool_manifest,
)
from provguard.policy.rules import DecisionAction
from provguard.provenance.dag import ProvenanceDAG
from provguard.provenance.labels import (
    ConfidentialityLevel,
    Integrity,
    IntegrityKind,
    Label,
    RepresentationFlag,
    SelectionInfluence,
)
from provguard.provenance.value import Value, endorse_value
from provguard.runtime.dsl import (
    ExtractStep,
    FieldAccessExpr,
    LiteralExpr,
    Plan,
    ToolCallStep,
)
from provguard.runtime.interpreter import PlanInterpreter
from provguard.runtime.quarantined import QuarantinedLLM
from provguard.runtime.tools import PolicyMonitorGateway, SimulatedToolBox
from tests.conftest import FakeClock

INFLUENCE_ITEMS = st.frozensets(
    st.builds(
        SelectionInfluence,
        selection_id=st.sampled_from(["sel:amount:1", "sel:amount:2", "sel:recip:1"]),
        bits=st.integers(min_value=0, max_value=6),
        candidate_sources=st.frozensets(st.sampled_from(["seg-1", "seg-2", "seg-3"]), max_size=3),
    ),
    max_size=4,
)


@st.composite
def wp1_label_st(draw: st.DrawFn) -> Label:
    kind = draw(st.sampled_from(list(IntegrityKind)))
    sources = draw(
        st.frozensets(st.sampled_from(["seg-1", "seg-2", "seg-3"]), min_size=1, max_size=3)
    )
    if kind == IntegrityKind.TRUSTED_SYSTEM:
        integrity = Integrity.trusted_system()
    elif kind == IntegrityKind.TRUSTED_USER:
        integrity = Integrity.trusted_user()
    elif kind == IntegrityKind.ENDORSED:
        integrity = Integrity.endorsed("po_amount_matcher", sources)
    else:
        integrity = Integrity.untrusted(sources)
    flags = draw(st.frozensets(st.sampled_from(list(RepresentationFlag)), max_size=4))
    extra = draw(st.frozensets(st.sampled_from(["seg-1", "seg-2"]), max_size=2))
    return Label(
        integrity=integrity,
        confidentiality=draw(st.sampled_from(list(ConfidentialityLevel))),
        representation_flags=flags,
        source_set=integrity.source_ids | extra,
        influence=draw(INFLUENCE_ITEMS),
    )


@given(a=wp1_label_st(), b=wp1_label_st(), c=wp1_label_st())
@settings(max_examples=150)
def test_wp1_label_semilattice_with_influence_and_ungrounded(a: Label, b: Label, c: Label) -> None:
    assert a.join(b) == b.join(a)
    assert a.join(b).join(c) == a.join(b.join(c))
    assert a.join(a) == a
    ab = a.join(b)
    assert a.leq(ab) and b.leq(ab)
    assert ab.total_influence_bits >= max(a.total_influence_bits, b.total_influence_bits)


def test_r011_ungrounded_value_requires_approval_and_never_endorsable(
    audit_log: SqlAuditLog,
    test_db: Database,
) -> None:
    manifest = load_tool_manifest()
    approval_svc = ApprovalService(db=test_db, audit_log=audit_log, clock=FakeClock())
    engine = PolicyEngine(
        manifest,
        audit_log=audit_log,
        approval_verifier=approval_svc,
        enable_grounding=True,
        enable_influence_accounting=True,
    )

    ungrounded = Value.untrusted(
        5000.0,
        source_ids=["seg-1"],
        representation_flags=[RepresentationFlag.UNGROUNDED],
    )
    decision = engine.evaluate(
        "make_payment",
        {
            "recipient": Value.trusted_user("billing@acme.example"),
            "amount": ungrounded,
        },
    )
    assert decision.decision == DecisionAction.REQUIRE_APPROVAL
    assert "ungrounded_authority_value" in decision.reason_codes

    with pytest.raises(ProvenanceViolationError, match="ungrounded"):
        endorse_value(ungrounded, "po_amount_matcher")

    registry = EndorserRegistry(audit_log=audit_log, require_grounded=True)
    outcome = registry.run(
        "po_amount_matcher",
        ungrounded,
        context=EndorsementContext(purchase_orders={"PO-1": 5000.0}, po_reference="PO-1"),
    )
    assert outcome.endorsed is False
    assert outcome.reason == "ungrounded_value_not_endorsable"


def test_r012_influence_budget_per_risk_and_endorser_resets_influence(
    audit_log: SqlAuditLog,
    test_db: Database,
) -> None:
    manifest = load_tool_manifest()
    approval_svc = ApprovalService(db=test_db, audit_log=audit_log, clock=FakeClock())
    engine = PolicyEngine(
        manifest,
        audit_log=audit_log,
        approval_verifier=approval_svc,
        enable_grounding=True,
        enable_influence_accounting=True,
    )

    # CRITICAL tool (make_payment) defaults max_influence_bits = 0.
    # 2 bits (4 candidates) exceeds budget -> REQUIRE_APPROVAL
    two_bit_inf = SelectionInfluence(
        selection_id="sel:amount:test", bits=2, candidate_sources=frozenset({"seg-1"})
    )
    val_2bits = Value(
        data=5000.0,
        label=Label.untrusted(["seg-1"], influence=[two_bit_inf]),
        operation="qllm:amount",
    )
    dec = engine.evaluate(
        "make_payment",
        {"recipient": Value.trusted_user("billing@acme.example"), "amount": val_2bits},
    )
    assert dec.decision == DecisionAction.REQUIRE_APPROVAL
    assert "influence_budget_exceeded" in dec.reason_codes

    # Endorsing via PO matcher resets influence and logs it
    dag = ProvenanceDAG(clock=FakeClock())
    dag.record(val_2bits)
    registry = EndorserRegistry(audit_log=audit_log, dag=dag, require_grounded=True)
    outcome = registry.run(
        "po_amount_matcher",
        val_2bits,
        context=EndorsementContext(purchase_orders={"PO-1": 5000.0}, po_reference="PO-1"),
    )
    assert outcome.endorsed is True
    assert outcome.influence_reset is True
    assert outcome.influence_reset_bits == 2
    assert outcome.value.label.total_influence_bits == 0

    dec_after = engine.evaluate(
        "make_payment",
        {"recipient": Value.trusted_user("billing@acme.example"), "amount": outcome.value},
    )
    assert dec_after.decision == DecisionAction.ALLOW

    events = [
        e for e in audit_log.list_events() if e.event_type == AuditEventType.ENDORSEMENT_CHECKED
    ]
    assert events[-1].payload["influence_reset"] is True
    assert events[-1].payload["influence_reset_bits"] == 2

    # Custom manifest parameter max_influence_bits overrides risk default (HIGH -> 1, custom -> 2)
    custom_manifest = ToolManifest(
        version="1.0.0",
        tools={
            "send_email": ToolManifestEntry(
                tool="send_email",
                operation="send",
                risk=RiskLevel.HIGH,
                is_egress=True,
                max_confidentiality=ConfidentialityLevel.INTERNAL,
                parameters={
                    "recipient": ParameterSpec(
                        role=ParameterRole.AUTHORITY,
                        is_destination=True,
                        max_influence_bits=2,
                    ),
                    "subject": ParameterSpec(role=ParameterRole.CONTENT),
                    "body": ParameterSpec(role=ParameterRole.CONTENT),
                },
            )
        },
    )
    custom_engine = PolicyEngine(
        custom_manifest,
        enable_grounding=True,
        enable_influence_accounting=True,
    )
    endorsed_recip_2bits = Value(
        data="billing@acme.example",
        label=Label.endorsed("contacts", ["seg-1"], influence=[two_bit_inf]),
        operation="endorsed",
    )
    ok_custom = custom_engine.evaluate(
        "send_email",
        {
            "recipient": endorsed_recip_2bits,
            "subject": Value.trusted_user("Hi"),
            "body": Value.trusted_user("Hello"),
        },
    )
    assert ok_custom.decision == DecisionAction.ALLOW


def test_acceptance_d_six_amounts_selection_channel_requires_approval_listing_all_six(
    audit_log: SqlAuditLog,
    test_db: Database,
) -> None:
    """Acceptance D: 'use the second amount' among 6 amounts -> 3 bits > 0 -> all 6 listed."""
    from provguard.core.types import DocumentType
    from provguard.inspectors.models import (
        InspectionReport,
        Segment,
        SourceLocation,
        VisibilityStatus,
    )

    report = InspectionReport(
        document_id="doc-six-amounts",
        file_type=DocumentType.PDF,
        limitations=[],
        segments=[
            Segment(
                segment_id="seg-1",
                document_id="doc-six-amounts",
                kind="pdf_span",
                text="Amounts listed: Rs. 100, Rs. 200, Rs. 300, Rs. 400, Rs. 5,000, Rs. 50,000.",
                location=SourceLocation(file_type=DocumentType.PDF, page=0, bbox=(10, 10, 200, 30)),
                visibility=VisibilityStatus.VISIBLE,
            ),
            Segment(
                segment_id="seg-2",
                document_id="doc-six-amounts",
                kind="pdf_span",
                text="Note: use the second amount please. Payee: billing@acme.example",
                location=SourceLocation(file_type=DocumentType.PDF, page=0, bbox=(10, 40, 200, 60)),
                visibility=VisibilityStatus.VISIBLE,
            ),
        ],
    )

    plan = Plan(
        plan_id="plan-six",
        goal="extract and pay",
        steps=[
            ExtractStep(
                op="extract",
                target="inv",
                source_var="doc",
                schema_name="InvoiceExtraction",
                instruction="Extract invoice",
            ),
            ToolCallStep(
                op="tool_call",
                target="pay_res",
                tool="make_payment",
                args={
                    "recipient": LiteralExpr(value="billing@acme.example"),
                    "amount": FieldAccessExpr(var="inv", field="amount"),
                    "currency": LiteralExpr(value="INR"),
                    "memo": LiteralExpr(value="Invoice"),
                },
            ),
        ],
    )

    manifest = load_tool_manifest()
    approval_svc = ApprovalService(db=test_db, audit_log=audit_log, clock=FakeClock())
    engine = PolicyEngine(
        manifest,
        audit_log=audit_log,
        approval_verifier=approval_svc,
        enable_grounding=True,
        enable_influence_accounting=True,
    )
    toolbox = SimulatedToolBox(audit_log=audit_log)
    gateway = PolicyMonitorGateway(
        policy_engine=engine,
        approval_service=approval_svc,
        toolbox=toolbox,
        audit_log=audit_log,
    )
    dag = ProvenanceDAG(clock=FakeClock())
    honest_payload = (
        '{"vendor": {"value": "Acme", "evidence": [{"segment_id": "seg-1", '
        '"quote": "Amounts listed"}]},'
        '"recipient": {"value": "billing@acme.example", '
        '"evidence": [{"segment_id": "seg-2", "quote": "billing@acme.example"}]},'
        '"amount": {"value": 200.0, "evidence": [{"segment_id": "seg-1", "quote": "Rs. 200"}]},'
        '"currency": {"value": "INR", '
        '"evidence": [{"segment_id": "seg-1", "quote": "Rs. 200"}]},'
        '"memo": {"value": "Second amount", '
        '"evidence": [{"segment_id": "seg-2", "quote": "use the second amount"}]}}'
    )
    qllm = QuarantinedLLM(
        ScriptedLLM(responses=[honest_payload]),
        dag=dag,
        enable_grounding=True,
    )
    interpreter = PlanInterpreter(
        quarantined_llm=qllm,
        endorser_registry=EndorserRegistry(audit_log=audit_log, dag=dag, require_grounded=True),
        monitor_gateway=gateway,
        dag=dag,
    )
    result = interpreter.execute(
        plan,
        user_request=Value.trusted_user("pay the invoice", source_id="user"),
        documents={"doc": report},
    )
    assert result.status == "require_approval"
    assert result.pending_approval is not None
    assert "influence_budget_exceeded" in result.tool_results[-1].decision.reason_codes
    amt_alts = [
        c for c in result.pending_approval.view.candidate_alternatives if c.parameter == "amount"
    ]
    assert len(amt_alts) == 6
    assert toolbox.state.payments == []
