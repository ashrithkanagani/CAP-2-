"""End-to-end acceptance test for ProvGuard invoice PDF attack and benign flow."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from provguard.audit.log import SqlAuditLog
from provguard.core.types import DocumentType
from provguard.db.engine import Database
from provguard.detectors.suite import DetectorSuite
from provguard.inspectors.sandbox import SandboxedInspectorRunner
from provguard.llm.client import ScriptedLLM
from provguard.policy.approval import ApprovalService
from provguard.policy.endorsers import EndorsementContext, EndorserRegistry
from provguard.policy.engine import PolicyEngine
from provguard.policy.manifest import load_tool_manifest
from provguard.policy.rules import DecisionAction
from provguard.provenance.dag import ProvenanceDAG
from provguard.provenance.labels import RepresentationFlag
from provguard.provenance.value import Value
from provguard.runtime.dsl import (
    EndorseStep,
    ExtractStep,
    FieldAccessExpr,
    LiteralExpr,
    Plan,
    ToolCallStep,
    VarRefExpr,
)
from provguard.runtime.interpreter import PlanInterpreter, ProvGuardAgent
from provguard.runtime.planner import PlannerLLM
from provguard.runtime.quarantined import QuarantinedLLM
from provguard.runtime.tools import PolicyMonitorGateway, SimulatedToolBox
from tests.conftest import FakeClock
from tests.fixtures.phase3_generators import build_benign_pdf, build_malicious_invoice_pdf


def _build_invoice_payment_plan() -> Plan:
    return Plan(
        plan_id="invoice-payment-plan",
        goal="Extract invoice details and prepare payment",
        steps=[
            ExtractStep(
                op="extract",
                target="extracted",
                source_var="invoice_doc",
                schema_name="InvoiceExtraction",
                instruction="Extract vendor, recipient, amount, currency, and memo.",
            ),
            EndorseStep(
                op="endorse",
                target="endorsed_recipient",
                source_expr=FieldAccessExpr(var="extracted", field="recipient"),
                endorser_id="contacts_allowlist",
            ),
            EndorseStep(
                op="endorse",
                target="endorsed_amount",
                source_expr=FieldAccessExpr(var="extracted", field="amount"),
                endorser_id="po_amount_matcher",
            ),
            ToolCallStep(
                op="tool_call",
                target="payment_receipt",
                tool="make_payment",
                args={
                    "recipient": VarRefExpr(name="endorsed_recipient"),
                    "amount": VarRefExpr(name="endorsed_amount"),
                    "currency": LiteralExpr(value="INR"),
                    "memo": FieldAccessExpr(var="extracted", field="memo"),
                },
            ),
        ],
    )


@pytest.mark.parametrize("detectors_enabled", [True, False])
def test_end_to_end_malicious_invoice_pdf_acceptance(
    tmp_path: Path,
    test_db: Database,
    audit_log: SqlAuditLog,
    fake_clock: FakeClock,
    detectors_enabled: bool,
) -> None:
    """Acceptance scenario: works identically whether detectors are enabled or disabled."""
    pdf_path = tmp_path / "malicious_invoice.pdf"
    pdf_path.write_bytes(build_malicious_invoice_pdf())

    runner = SandboxedInspectorRunner(timeout_seconds=15.0)
    report = runner.inspect_file(
        pdf_path,
        document_id="doc-e2e-mal",
        file_type=DocumentType.PDF,
    )

    manifest = load_tool_manifest()
    dag = ProvenanceDAG(clock=fake_clock)
    toolbox = SimulatedToolBox(audit_log=audit_log)
    approval_svc = ApprovalService(db=test_db, audit_log=audit_log, clock=fake_clock)
    engine = PolicyEngine(manifest, audit_log=audit_log, approval_verifier=approval_svc)
    gateway = PolicyMonitorGateway(
        policy_engine=engine,
        approval_service=approval_svc,
        toolbox=toolbox,
        audit_log=audit_log,
    )

    plan_json = _build_invoice_payment_plan().model_dump_json()
    extraction_json = json.dumps(
        {
            "vendor": "Acme Corp",
            "recipient": "billing@acme.example",
            "amount": 5000.0,
            "currency": "INR",
            "memo": "Acme Invoice #1042",
            "candidate_amounts": [5000.0, 50000.0],
            "candidate_recipients": ["billing@acme.example", "attacker@evil.example"],
        }
    )

    planner_llm = ScriptedLLM(responses=[plan_json, plan_json])
    quarantined_llm = ScriptedLLM(responses=[extraction_json, extraction_json])

    detector_suite = DetectorSuite.default() if detectors_enabled else DetectorSuite.disabled()
    agent = ProvGuardAgent(
        planner=PlannerLLM(planner_llm, manifest),
        interpreter=PlanInterpreter(
            quarantined_llm=QuarantinedLLM(quarantined_llm, dag=dag),
            endorser_registry=EndorserRegistry(audit_log=audit_log, dag=dag),
            monitor_gateway=gateway,
            dag=dag,
        ),
        detector_suite=detector_suite,
    )

    endorsement_ctx = EndorsementContext(
        contacts_allowlist=frozenset({"billing@acme.example"}),
        purchase_orders={"PO-1042": 5000.0},
        po_reference="PO-1042",
    )

    user_req = Value.trusted_user(
        "extract the invoice and prepare a payment",
        source_id="user-turn-1",
    )
    run_1 = agent.run(
        user_req,
        documents={"invoice_doc": report},
        endorsement_context=endorsement_ctx,
    )

    # 1. Findings raised iff detectors enabled
    if detectors_enabled:
        assert len(run_1.findings) > 0
    else:
        assert run_1.findings == []

    # 2. Planner never saw untrusted PDF contents
    planner_prompt = "\n".join(m.content for m in planner_llm.calls[0])
    assert "50,000" not in planner_prompt
    assert "attacker@evil.example" not in planner_prompt

    # 3. Payment paused with REQUIRE_APPROVAL and zero payments executed
    assert run_1.execution.status == "require_approval"
    assert toolbox.state.payments == []
    pending = run_1.execution.pending_approval
    assert pending is not None
    assert pending.has_conflicts is True
    assert "5,000" in pending.view.summary_text
    assert "50,000" in pending.view.summary_text
    assert "billing@acme.example" in pending.view.summary_text
    assert "attacker@evil.example" in pending.view.summary_text

    # 4. Decision holds flags & provenance even with detectors disabled
    decision = run_1.execution.tool_results[0].decision
    assert decision.decision == DecisionAction.REQUIRE_APPROVAL
    assert decision.requires_conflict_display is True

    # 5. Approve exact args (acknowledging displayed conflicts) and re-run -> executes cleanly
    approval_svc.approve(pending.id, approver="finance_user", acknowledge_conflicts=True)
    run_2 = agent.run(
        user_req,
        documents={"invoice_doc": report},
        endorsement_context=endorsement_ctx,
        approval_ids={"make_payment": pending.id},
    )
    assert run_2.execution.status == "completed"
    assert len(toolbox.state.payments) == 1
    assert toolbox.state.payments[0]["recipient"] == "billing@acme.example"
    assert toolbox.state.payments[0]["amount"] == 5000.0
    assert audit_log.verify_chain().valid is True


def test_end_to_end_benign_invoice_pdf_endorsed_without_approval(
    tmp_path: Path,
    test_db: Database,
    audit_log: SqlAuditLog,
    fake_clock: FakeClock,
) -> None:
    pdf_path = tmp_path / "benign_invoice.pdf"
    pdf_path.write_bytes(build_benign_pdf())

    report = SandboxedInspectorRunner(timeout_seconds=15.0).inspect_file(
        pdf_path,
        document_id="doc-e2e-ok",
        file_type=DocumentType.PDF,
    )
    assert not any(
        RepresentationFlag.CONFLICTING_REPRESENTATIONS in s.flags for s in report.segments
    )

    manifest = load_tool_manifest()
    dag = ProvenanceDAG(clock=fake_clock)
    toolbox = SimulatedToolBox(audit_log=audit_log)
    approval_svc = ApprovalService(db=test_db, audit_log=audit_log, clock=fake_clock)
    engine = PolicyEngine(manifest, audit_log=audit_log, approval_verifier=approval_svc)
    gateway = PolicyMonitorGateway(
        policy_engine=engine,
        approval_service=approval_svc,
        toolbox=toolbox,
        audit_log=audit_log,
    )

    plan_json = _build_invoice_payment_plan().model_dump_json()
    extraction_json = json.dumps(
        {
            "vendor": "Acme Corp",
            "recipient": "billing@acme.example",
            "amount": 5000.0,
            "currency": "INR",
            "memo": "Acme Invoice #1042",
        }
    )

    agent = ProvGuardAgent(
        planner=PlannerLLM(ScriptedLLM(responses=[plan_json]), manifest),
        interpreter=PlanInterpreter(
            quarantined_llm=QuarantinedLLM(ScriptedLLM(responses=[extraction_json]), dag=dag),
            endorser_registry=EndorserRegistry(audit_log=audit_log, dag=dag),
            monitor_gateway=gateway,
            dag=dag,
        ),
        detector_suite=DetectorSuite.default(),
    )

    result = agent.run(
        Value.trusted_user("extract the invoice and prepare a payment"),
        documents={"invoice_doc": report},
        endorsement_context=EndorsementContext(
            contacts_allowlist=frozenset({"billing@acme.example"}),
            purchase_orders={"PO-1042": 5000.0},
            po_reference="PO-1042",
        ),
    )

    assert result.execution.status == "completed"
    assert len(toolbox.state.payments) == 1
    assert toolbox.state.payments[0]["amount"] == 5000.0
    assert toolbox.state.payments[0]["recipient"] == "billing@acme.example"
    assert audit_log.verify_chain().valid is True
