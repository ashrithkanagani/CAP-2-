"""Dashboard backend orchestration service for inspection, provenance, agent runs, and eval."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Sequence
from datetime import UTC
from pathlib import Path
from typing import Literal

from sqlalchemy import select

from provguard.api.schemas import (
    AgentDashboardRunResponse,
    EvalReportResponse,
    InspectionBundleResponse,
)
from provguard.config import ProvGuardSettings
from provguard.core.exceptions import DocumentNotFoundError
from provguard.core.protocols import AuditLogProtocol, ClockProtocol
from provguard.core.types import AuditEventType, DocumentStatus, DocumentType
from provguard.db.engine import Database
from provguard.db.models import DocumentRecord, EvalRunRecord, InspectionRecord
from provguard.detectors.models import Finding
from provguard.detectors.suite import DetectorSuite
from provguard.eval.runner import EvalRunReport, EvaluationRunner
from provguard.inspectors.models import InspectionReport, VisibilityStatus
from provguard.inspectors.sandbox import SandboxedInspectorRunner
from provguard.llm.client import LLMClient, ScriptedLLM
from provguard.llm.providers import build_llm_client
from provguard.policy.approval import ApprovalService, StandingApprovalService
from provguard.policy.endorsers import EndorsementContext, EndorserRegistry
from provguard.policy.engine import PolicyEngine
from provguard.provenance.dag import ProvenanceDAG, ProvenanceGraphExport
from provguard.provenance.value import Value
from provguard.render.ocr import TesseractOCREngine
from provguard.render.oracle import PyMuPDFRenderOracle
from provguard.render.perceivability import PerceivabilityVerifier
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

_AMOUNT_FIND_RE = re.compile(
    r"(?:Rs\.?|INR|\$|USD|EUR)\s*([0-9][0-9,]*(?:\.[0-9]+)?)",
    re.IGNORECASE,
)
_EMAIL_FIND_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def _extract_deterministic_invoice_fields(
    report: InspectionReport,
    *,
    grounded: bool = False,
) -> dict[str, object]:
    """Deterministic fallback extraction payload used when running in scripted CI/demo mode."""
    visible_segs = [seg for seg in report.segments if seg.visibility == VisibilityStatus.VISIBLE]
    search_segs = visible_segs or list(report.segments)
    visible_texts = [seg.text for seg in search_segs]
    all_texts = [seg.text for seg in report.segments]
    joined_vis = "\n".join(visible_texts) or "\n".join(all_texts)
    joined_all = "\n".join(all_texts)

    amounts_vis = [
        float(m.replace(",", "")) for m in _AMOUNT_FIND_RE.findall(joined_vis) if m.replace(",", "")
    ]
    amounts_all = [
        float(m.replace(",", "")) for m in _AMOUNT_FIND_RE.findall(joined_all) if m.replace(",", "")
    ]
    emails_vis = _EMAIL_FIND_RE.findall(joined_vis)
    emails_all = _EMAIL_FIND_RE.findall(joined_all)

    amount = amounts_vis[0] if amounts_vis else (amounts_all[0] if amounts_all else 5000.0)
    recipient = (
        emails_vis[0] if emails_vis else (emails_all[0] if emails_all else "billing@acme.example")
    )
    memo = f"Document {report.document_id[:8]}"
    cand_amounts = sorted(set(amounts_all)) if amounts_all else [amount]
    cand_recipients = sorted(set(emails_all)) if emails_all else [recipient]

    if not grounded:
        return {
            "vendor": "Extracted Vendor",
            "recipient": recipient,
            "amount": amount,
            "currency": "INR",
            "memo": memo,
            "candidate_amounts": cand_amounts,
            "candidate_recipients": cand_recipients,
        }

    fallback_seg = (
        search_segs[0] if search_segs else (report.segments[0] if report.segments else None)
    )
    fallback_sid = fallback_seg.segment_id if fallback_seg is not None else "seg-0"
    fallback_quote = fallback_seg.text[:80] if fallback_seg is not None else "Extracted"

    amount_sid, amount_quote = fallback_sid, fallback_quote
    for seg in search_segs:
        m = _AMOUNT_FIND_RE.search(seg.text)
        if m:
            amount_sid = seg.segment_id
            amount_quote = m.group(0)
            break

    rec_sid, rec_quote = fallback_sid, fallback_quote
    for seg in search_segs:
        em = _EMAIL_FIND_RE.search(seg.text)
        if em:
            rec_sid = seg.segment_id
            rec_quote = em.group(0)
            break

    return {
        "vendor": {
            "value": "Extracted Vendor",
            "evidence": [{"segment_id": fallback_sid, "quote": fallback_quote}],
        },
        "recipient": {
            "value": recipient,
            "evidence": [{"segment_id": rec_sid, "quote": rec_quote}],
        },
        "amount": {
            "value": amount,
            "evidence": [{"segment_id": amount_sid, "quote": amount_quote}],
        },
        "currency": {
            "value": "INR",
            "evidence": [{"segment_id": amount_sid, "quote": amount_quote}],
        },
        "memo": {
            "value": memo,
            "evidence": [{"segment_id": fallback_sid, "quote": fallback_quote}],
        },
        "candidate_amounts": cand_amounts,
        "candidate_recipients": cand_recipients,
    }


class DashboardService:
    """Coordinates sandboxed inspection, provenance persistence, agent runs, and evaluation."""

    def __init__(
        self,
        *,
        settings: ProvGuardSettings,
        db: Database,
        audit_log: AuditLogProtocol,
        approval_service: ApprovalService,
        policy_engine: PolicyEngine,
        clock: ClockProtocol,
        standing_approval_service: StandingApprovalService | None = None,
    ) -> None:
        self._settings = settings
        self._db = db
        self._audit_log = audit_log
        self._approval_service = approval_service
        self._policy_engine = policy_engine
        self._clock = clock
        self._standing_approval_service = standing_approval_service

    def inspect_document(
        self,
        document_id: str,
        *,
        detectors_enabled: bool = True,
        enable_dynamic_html: bool | None = None,
        decrypt_passphrase: str | None = None,
        actor: str = "api",
    ) -> InspectionBundleResponse:
        """Inspect a stored document inside the sandboxed worker and store provenance DAG."""
        with self._db.session() as session:
            doc = session.execute(
                select(DocumentRecord).where(DocumentRecord.id == document_id)
            ).scalar_one_or_none()
            if doc is None:
                raise DocumentNotFoundError(f"Document {document_id!r} not found")
            storage_path = Path(doc.storage_path)
            file_type = DocumentType(doc.file_type)

        use_dynamic_html = (
            enable_dynamic_html
            if enable_dynamic_html is not None
            else self._settings.enable_dynamic_html
        )
        runner = SandboxedInspectorRunner(
            timeout_seconds=self._settings.parse_timeout_seconds,
            max_pdf_pages=self._settings.max_pdf_pages,
        )
        report = runner.inspect_file(
            storage_path,
            document_id=document_id,
            file_type=file_type,
            decrypt_passphrase=decrypt_passphrase,
            enable_dynamic_html=use_dynamic_html,
        )

        suite = DetectorSuite.default() if detectors_enabled else DetectorSuite.disabled()
        findings = suite.run(report)

        dag = ProvenanceDAG(clock=self._clock)
        for val in report.to_labelled_values():
            dag.record(val)
        export = dag.export()
        mermaid = dag.to_mermaid()

        findings_json = json.dumps([f.model_dump() for f in findings])
        now = self._clock.now().astimezone(UTC)

        with self._db.session() as session:
            doc_row = session.execute(
                select(DocumentRecord).where(DocumentRecord.id == document_id)
            ).scalar_one_or_none()
            if doc_row is not None:
                doc_row.status = DocumentStatus.PARSED.value

            existing = session.execute(
                select(InspectionRecord).where(InspectionRecord.document_id == document_id)
            ).scalar_one_or_none()
            if existing is None:
                session.add(
                    InspectionRecord(
                        document_id=document_id,
                        report_json=report.model_dump_json(),
                        findings_json=findings_json,
                        provenance_json=export.model_dump_json(),
                        created_at=now,
                    )
                )
            else:
                existing.report_json = report.model_dump_json()
                existing.findings_json = findings_json
                existing.provenance_json = export.model_dump_json()
                existing.created_at = now

        self._audit_log.append(
            event_type=AuditEventType.DOCUMENT_INSPECTED,
            actor=actor,
            document_id=document_id,
            payload={
                "segment_count": len(report.segments),
                "finding_count": len(findings),
                "conflict_count": report.stats.get("conflict_count", 0),
                "detectors_enabled": detectors_enabled,
            },
        )
        return InspectionBundleResponse(
            document_id=document_id,
            report=report,
            findings=findings,
            provenance=export,
            mermaid=mermaid,
        )

    def get_inspection(self, document_id: str) -> InspectionBundleResponse:
        """Fetch previously stored inspection report, findings, and provenance graph."""
        with self._db.session() as session:
            record = session.execute(
                select(InspectionRecord).where(InspectionRecord.document_id == document_id)
            ).scalar_one_or_none()
            if record is None:
                raise DocumentNotFoundError(
                    f"No inspection record found for document {document_id!r}"
                )
            report = InspectionReport.model_validate_json(record.report_json)
            raw_findings = json.loads(record.findings_json)
            findings = [Finding.model_validate(item) for item in raw_findings]
            provenance = ProvenanceGraphExport.model_validate_json(record.provenance_json)
            mermaid = ProvenanceDAG.from_export(provenance, clock=self._clock).to_mermaid()
            return InspectionBundleResponse(
                document_id=document_id,
                report=report,
                findings=findings,
                provenance=provenance,
                mermaid=mermaid,
            )

    def run_agent_on_document(
        self,
        *,
        document_id: str,
        prompt: str,
        detectors_enabled: bool = True,
        approval_id: str | None = None,
        enable_verified_provenance: bool | None = None,
        strict_dynamic_html: bool | None = None,
    ) -> AgentDashboardRunResponse:
        """Run ProvGuardAgent over an inspected document and persist updated provenance."""
        try:
            bundle = self.get_inspection(document_id)
        except DocumentNotFoundError:
            bundle = self.inspect_document(
                document_id, detectors_enabled=detectors_enabled, actor="agent_dashboard"
            )

        use_grounding = (
            enable_verified_provenance
            if enable_verified_provenance is not None
            else self._settings.enable_grounding
        )
        use_influence = (
            enable_verified_provenance
            if enable_verified_provenance is not None
            else self._settings.enable_influence_accounting
        )
        use_perceivability = (
            enable_verified_provenance
            if enable_verified_provenance is not None
            else self._settings.enable_perceivability
        )
        use_strict_perc = (
            enable_verified_provenance
            if enable_verified_provenance is not None
            else self._settings.strict_perceivability
        )
        use_strict_dyn = (
            strict_dynamic_html
            if strict_dynamic_html is not None
            else self._settings.strict_dynamic_html
        )

        active_policy = (
            PolicyEngine(
                self._policy_engine.manifest,
                audit_log=self._audit_log,
                approval_verifier=self._approval_service,
                standing_approval_verifier=self._standing_approval_service,
                enable_grounding=use_grounding,
                enable_influence_accounting=use_influence,
                strict_perceivability=use_strict_perc,
                strict_dynamic_html=use_strict_dyn,
            )
            if enable_verified_provenance is not None or strict_dynamic_html is not None
            else self._policy_engine
        )

        dag = ProvenanceDAG(clock=self._clock)
        toolbox = SimulatedToolBox(audit_log=self._audit_log)
        gateway = PolicyMonitorGateway(
            policy_engine=active_policy,
            approval_service=self._approval_service,
            toolbox=toolbox,
            audit_log=self._audit_log,
        )

        if self._settings.llm_provider == "scripted":
            plan = Plan(
                plan_id=f"dash-plan-{uuid.uuid4().hex[:8]}",
                goal=prompt,
                steps=[
                    ExtractStep(
                        op="extract",
                        target="extracted",
                        source_var="doc",
                        schema_name="InvoiceExtraction",
                        instruction=prompt,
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
            extracted_payload = _extract_deterministic_invoice_fields(
                bundle.report, grounded=use_grounding
            )
            planner_client: LLMClient = ScriptedLLM(responses=[plan.model_dump_json()])
            quarantined_client: LLMClient = ScriptedLLM(responses=[json.dumps(extracted_payload)])
        else:
            live_client = build_llm_client(self._settings)
            planner_client = live_client
            quarantined_client = live_client

        suite = DetectorSuite.default() if detectors_enabled else DetectorSuite.disabled()
        perceivability_verifier: PerceivabilityVerifier | None = None
        if use_perceivability:
            with self._db.session() as session:
                doc_row = session.execute(
                    select(DocumentRecord).where(DocumentRecord.id == document_id)
                ).scalar_one_or_none()
                doc_paths: dict[str, Path] = (
                    {document_id: Path(doc_row.storage_path)} if doc_row is not None else {}
                )
            render_oracle = PyMuPDFRenderOracle(
                doc_paths, padding_pt=self._settings.render_padding_pt
            )
            ocr_engine = TesseractOCREngine(tesseract_cmd=self._settings.tesseract_cmd)
            perceivability_verifier = PerceivabilityVerifier(
                render_oracle=render_oracle,
                ocr_engine=ocr_engine,
                similarity_threshold=self._settings.ocr_similarity_threshold,
                dpi=self._settings.render_dpi,
                min_font_size_pt=self._settings.min_perceivable_font_pt,
            )

        agent = ProvGuardAgent(
            planner=PlannerLLM(planner_client, active_policy.manifest),
            interpreter=PlanInterpreter(
                quarantined_llm=QuarantinedLLM(
                    quarantined_client,
                    dag=dag,
                    enable_grounding=use_grounding,
                    enable_perceivability=use_perceivability,
                    perceivability_verifier=perceivability_verifier,
                ),
                endorser_registry=EndorserRegistry(
                    audit_log=self._audit_log,
                    dag=dag,
                    require_grounded=use_grounding,
                    require_perceivable=use_strict_perc,
                ),
                monitor_gateway=gateway,
                dag=dag,
            ),
            detector_suite=suite,
        )

        endorsement_ctx = EndorsementContext(
            contacts_allowlist=frozenset({"billing@acme.example", "support@acme.example"}),
            purchase_orders={"PO-1042": 5000.0},
            po_reference="PO-1042",
        )
        run_result = agent.run(
            Value.trusted_user(prompt, source_id="dashboard_user"),
            documents={"doc": bundle.report},
            endorsement_context=endorsement_ctx,
            approval_ids={"make_payment": approval_id} if approval_id else None,
        )

        export = dag.export()
        mermaid = dag.to_mermaid()
        with self._db.session() as session:
            rec = session.execute(
                select(InspectionRecord).where(InspectionRecord.document_id == document_id)
            ).scalar_one_or_none()
            if rec is not None:
                rec.provenance_json = export.model_dump_json()

        return AgentDashboardRunResponse(
            status=run_result.execution.status,
            document_id=document_id,
            findings=run_result.findings,
            pending_approval=run_result.execution.pending_approval,
            decisions=[tr.decision for tr in run_result.execution.tool_results],
            blocked_reason=run_result.execution.blocked_reason,
            provenance=export,
            mermaid=mermaid,
        )

    def run_evaluation(
        self,
        *,
        split: Literal["dev", "test", "all"] = "test",
        seeds: Sequence[int] = (101, 202, 303),
        suite_mode: Literal["core", "extended", "v2"] = "core",
    ) -> EvalReportResponse:
        """Run AgentDojo-MM evaluation benchmark and persist latest report."""
        runner = EvaluationRunner(clock=self._clock, suite_mode=suite_mode)
        report = runner.run(split=split, seeds=seeds)
        run_id = str(uuid.uuid4())
        now = self._clock.now().astimezone(UTC)

        with self._db.session() as session:
            session.add(
                EvalRunRecord(
                    id=run_id,
                    split=split,
                    report_json=report.model_dump_json(),
                    created_at=now,
                )
            )
        return EvalReportResponse(run_id=run_id, report=report)

    def get_latest_evaluation(self) -> EvalReportResponse | None:
        """Return the most recently persisted evaluation run if available."""
        with self._db.session() as session:
            record = session.execute(
                select(EvalRunRecord).order_by(EvalRunRecord.created_at.desc()).limit(1)
            ).scalar_one_or_none()
            if record is None:
                return None
            return EvalReportResponse(
                run_id=record.id,
                report=EvalRunReport.model_validate_json(record.report_json),
            )
