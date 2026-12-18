"""FastAPI dependency container and route definitions."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from fastapi import APIRouter, Depends, File, Query, Request, UploadFile, status

from provguard.api.dashboard_service import DashboardService
from provguard.api.schemas import (
    AgentDashboardRunResponse,
    AgentRunRequest,
    ApprovalDecisionRequest,
    ApprovalListResponse,
    AuditEventResponse,
    AuditListResponse,
    ChainVerificationResponse,
    DocumentListResponse,
    DocumentResponse,
    EvalReportResponse,
    EvalTriggerRequest,
    HealthResponse,
    InspectionBundleResponse,
    InspectRequest,
    StandingApprovalCreateRequest,
    StandingApprovalListResponse,
    SystemStatusResponse,
)
from provguard.config import ProvGuardSettings
from provguard.core.protocols import (
    AuditLogProtocol,
    ClockProtocol,
    FileStorageProtocol,
    FileTypeDetectorProtocol,
)
from provguard.core.types import AuditEvent, DocumentMetadata
from provguard.db.engine import Database
from provguard.eval.runner import probe_backends_available
from provguard.ingest.service import IngestService
from provguard.policy.approval import (
    ApprovalRequest,
    ApprovalService,
    ApprovalStatus,
    StandingApprovalInfo,
    StandingApprovalService,
)
from provguard.policy.engine import PolicyEngine


@dataclass(frozen=True)
class AppContainer:
    """Explicit dependency container attached to FastAPI app.state."""

    settings: ProvGuardSettings
    db: Database
    clock: ClockProtocol
    detector: FileTypeDetectorProtocol
    storage: FileStorageProtocol
    audit_log: AuditLogProtocol
    ingest_service: IngestService
    approval_service: ApprovalService
    standing_approval_service: StandingApprovalService | None
    policy_engine: PolicyEngine
    dashboard_service: DashboardService


def get_container(request: Request) -> AppContainer:
    """Resolve the DI container from the current FastAPI application state."""
    container = getattr(request.app.state, "container", None)
    if not isinstance(container, AppContainer):
        raise RuntimeError("Application DI container is not initialized")
    return container


def _to_document_response(doc: DocumentMetadata) -> DocumentResponse:
    return DocumentResponse(
        id=doc.id,
        sha256=doc.sha256,
        original_filename=doc.original_filename,
        declared_mime=doc.declared_mime,
        detected_mime=doc.detected_mime,
        file_type=doc.file_type,
        size_bytes=doc.size_bytes,
        status=doc.status,
        metadata=doc.metadata,
        created_at=doc.created_at,
    )


def _to_audit_response(event: AuditEvent) -> AuditEventResponse:
    return AuditEventResponse(
        seq=event.seq,
        event_id=event.event_id,
        timestamp=event.timestamp,
        event_type=event.event_type,
        actor=event.actor,
        document_id=event.document_id,
        payload=event.payload,
        prev_hash=event.prev_hash,
        event_hash=event.event_hash,
    )


router = APIRouter()


@router.get("/health", response_model=HealthResponse)
def health_check(container: AppContainer = Depends(get_container)) -> HealthResponse:
    """Return service health and environment summary."""
    return HealthResponse(
        status="ok",
        app_name=container.settings.app_name,
        environment=container.settings.environment,
    )


@router.get("/api/v1/system/status", response_model=SystemStatusResponse)
def system_status(container: AppContainer = Depends(get_container)) -> SystemStatusResponse:
    """Return active LLM provider/model, feature flags, and native backend probe."""
    s = container.settings
    return SystemStatusResponse(
        llm_provider=s.llm_provider,
        llm_model=s.llm_model,
        enable_grounding=s.enable_grounding,
        enable_influence_accounting=s.enable_influence_accounting,
        enable_perceivability=s.enable_perceivability,
        strict_perceivability=s.strict_perceivability,
        enable_dynamic_html=s.enable_dynamic_html,
        strict_dynamic_html=s.strict_dynamic_html,
        backends_available=probe_backends_available(),
    )


@router.post(
    "/api/v1/documents",
    response_model=DocumentResponse,
    status_code=status.HTTP_201_CREATED,
)
def upload_document(
    file: UploadFile = File(...),
    container: AppContainer = Depends(get_container),
) -> DocumentResponse:
    """Ingest an untrusted document with magic-byte checks, hashing, and isolated storage."""
    doc = container.ingest_service.ingest_upload(
        stream=file.file,
        filename=file.filename,
        declared_mime=file.content_type,
        actor="api",
    )
    return _to_document_response(doc)


@router.get("/api/v1/documents", response_model=DocumentListResponse)
def list_documents(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    container: AppContainer = Depends(get_container),
) -> DocumentListResponse:
    """List ingested documents."""
    docs = container.ingest_service.list_documents(limit=limit, offset=offset)
    items = [_to_document_response(doc) for doc in docs]
    return DocumentListResponse(items=items, count=len(items))


@router.get("/api/v1/documents/{document_id}", response_model=DocumentResponse)
def get_document(
    document_id: str,
    container: AppContainer = Depends(get_container),
) -> DocumentResponse:
    """Retrieve metadata for a specific ingested document."""
    doc = container.ingest_service.get_document(document_id)
    return _to_document_response(doc)


@router.post(
    "/api/v1/documents/{document_id}/inspect",
    response_model=InspectionBundleResponse,
)
def inspect_document(
    document_id: str,
    body: InspectRequest | None = None,
    container: AppContainer = Depends(get_container),
) -> InspectionBundleResponse:
    """Run sandboxed format inspection, detectors, and build the provenance DAG."""
    detectors_enabled = body.detectors_enabled if body is not None else True
    return container.dashboard_service.inspect_document(
        document_id,
        detectors_enabled=detectors_enabled,
        enable_dynamic_html=body.enable_dynamic_html if body is not None else None,
        decrypt_passphrase=body.decrypt_passphrase if body is not None else None,
    )


@router.get(
    "/api/v1/documents/{document_id}/inspection",
    response_model=InspectionBundleResponse,
)
def get_document_inspection(
    document_id: str,
    container: AppContainer = Depends(get_container),
) -> InspectionBundleResponse:
    """Retrieve stored inspection report, advisory findings, and provenance graph."""
    return container.dashboard_service.get_inspection(document_id)


@router.post("/api/v1/agent/run", response_model=AgentDashboardRunResponse)
def run_agent(
    body: AgentRunRequest,
    container: AppContainer = Depends(get_container),
) -> AgentDashboardRunResponse:
    """Run ProvGuardAgent on an uploaded document and return provenance & approval state."""
    return container.dashboard_service.run_agent_on_document(
        document_id=body.document_id,
        prompt=body.prompt,
        detectors_enabled=body.detectors_enabled,
        approval_id=body.approval_id,
        enable_verified_provenance=body.enable_verified_provenance,
        strict_dynamic_html=body.strict_dynamic_html,
    )


@router.get("/api/v1/approvals", response_model=ApprovalListResponse)
def list_approvals(
    approval_status: ApprovalStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=100, ge=1, le=500),
    container: AppContainer = Depends(get_container),
) -> ApprovalListResponse:
    """List pending, approved, or denied approval requests."""
    items = container.approval_service.list_requests(status=approval_status, limit=limit)
    return ApprovalListResponse(items=items, count=len(items))


@router.get("/api/v1/approvals/{approval_id}", response_model=ApprovalRequest)
def get_approval(
    approval_id: str,
    container: AppContainer = Depends(get_container),
) -> ApprovalRequest:
    """Retrieve details for a specific approval request."""
    return container.approval_service.get_request(approval_id)


@router.post("/api/v1/approvals/{approval_id}/approve", response_model=ApprovalRequest)
def approve_request(
    approval_id: str,
    body: ApprovalDecisionRequest,
    container: AppContainer = Depends(get_container),
) -> ApprovalRequest:
    """Approve a pending request after acknowledging any displayed conflicts."""
    return container.approval_service.approve(
        approval_id,
        approver=body.approver,
        acknowledge_conflicts=body.acknowledge_conflicts,
        typed_confirmation=body.typed_confirmation,
    )


@router.get("/api/v1/standing-approvals", response_model=StandingApprovalListResponse)
def list_standing_approvals(
    active_only: bool = Query(default=True),
    container: AppContainer = Depends(get_container),
) -> StandingApprovalListResponse:
    """List scoped, signed standing approvals."""
    svc = container.standing_approval_service
    items = svc.list_standing_approvals(active_only=active_only) if svc is not None else []
    return StandingApprovalListResponse(items=items, count=len(items))


@router.post("/api/v1/standing-approvals", response_model=StandingApprovalInfo)
def create_standing_approval(
    body: StandingApprovalCreateRequest,
    container: AppContainer = Depends(get_container),
) -> StandingApprovalInfo:
    """Create a signed, expiring, amount-capped standing approval rule."""
    svc = container.standing_approval_service
    if svc is None:
        raise RuntimeError("StandingApprovalService is not configured")
    expires_at = container.clock.now() + timedelta(days=body.expires_days)
    return svc.create_standing_approval(
        tool=body.tool,
        vendor=body.vendor,
        max_amount=body.max_amount,
        currency=body.currency,
        expires_at=expires_at,
        created_by=body.created_by,
    )


@router.delete("/api/v1/standing-approvals/{standing_id}")
def revoke_standing_approval(
    standing_id: str,
    actor: str = Query(default="security_reviewer"),
    container: AppContainer = Depends(get_container),
) -> dict[str, str]:
    """Revoke a standing approval entry."""
    svc = container.standing_approval_service
    if svc is not None:
        svc.revoke(standing_id, actor=actor)
    return {"status": "revoked", "id": standing_id}


@router.post("/api/v1/approvals/{approval_id}/deny", response_model=ApprovalRequest)
def deny_request(
    approval_id: str,
    body: ApprovalDecisionRequest,
    container: AppContainer = Depends(get_container),
) -> ApprovalRequest:
    """Deny a pending approval request."""
    return container.approval_service.deny(
        approval_id,
        approver=body.approver,
        reason=body.reason,
    )


@router.post("/api/v1/eval/run", response_model=EvalReportResponse)
def trigger_evaluation(
    body: EvalTriggerRequest | None = None,
    container: AppContainer = Depends(get_container),
) -> EvalReportResponse:
    """Run AgentDojo-MM evaluation benchmark and store results."""
    req = body or EvalTriggerRequest()
    return container.dashboard_service.run_evaluation(
        split=req.split, seeds=req.seeds, suite_mode=req.suite_mode
    )


@router.get("/api/v1/eval/latest", response_model=EvalReportResponse | None)
def get_latest_evaluation(
    container: AppContainer = Depends(get_container),
) -> EvalReportResponse | None:
    """Retrieve the latest stored evaluation run, or null if none has run."""
    return container.dashboard_service.get_latest_evaluation()


@router.get("/api/v1/audit", response_model=AuditListResponse)
def list_audit_events(
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    container: AppContainer = Depends(get_container),
) -> AuditListResponse:
    """List hash-chained audit events in sequence order."""
    events = container.audit_log.list_events(limit=limit, offset=offset)
    items = [_to_audit_response(event) for event in events]
    return AuditListResponse(items=items, count=len(items))


@router.get("/api/v1/audit/verify", response_model=ChainVerificationResponse)
def verify_audit_chain(
    container: AppContainer = Depends(get_container),
) -> ChainVerificationResponse:
    """Verify hash-chain integrity over the full audit log."""
    result = container.audit_log.verify_chain()
    return ChainVerificationResponse(
        valid=result.valid,
        checked_count=result.checked_count,
        broken_at_seq=result.broken_at_seq,
        reason=result.reason,
    )
