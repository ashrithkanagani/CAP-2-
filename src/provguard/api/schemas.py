"""Pydantic v2 HTTP request/response schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from provguard.core.types import AuditEventType, DocumentStatus, DocumentType
from provguard.detectors.models import Finding
from provguard.eval.runner import EvalRunReport
from provguard.inspectors.models import InspectionReport
from provguard.policy.approval import ApprovalRequest, ApprovalStatus, StandingApprovalInfo
from provguard.policy.engine import PolicyDecision
from provguard.provenance.dag import ProvenanceGraphExport


class HealthResponse(BaseModel):
    """API health status response."""

    model_config = ConfigDict(frozen=True)

    status: str
    app_name: str
    environment: str


class SystemStatusResponse(BaseModel):
    """Runtime LLM configuration, security feature flags, and backend availability."""

    model_config = ConfigDict(frozen=True)

    llm_provider: str
    llm_model: str
    enable_grounding: bool
    enable_influence_accounting: bool
    enable_perceivability: bool
    strict_perceivability: bool
    enable_dynamic_html: bool
    strict_dynamic_html: bool
    backends_available: dict[str, dict[str, Any]] = Field(default_factory=dict)


class DocumentResponse(BaseModel):
    """Public metadata returned for an ingested document (never leaks disk storage paths)."""

    model_config = ConfigDict(frozen=True)

    id: str
    sha256: str
    original_filename: str
    declared_mime: str | None
    detected_mime: str
    file_type: DocumentType
    size_bytes: int
    status: DocumentStatus
    metadata: dict[str, Any]
    created_at: datetime


class DocumentListResponse(BaseModel):
    """Paginated list of documents."""

    model_config = ConfigDict(frozen=True)

    items: list[DocumentResponse]
    count: int


class InspectionBundleResponse(BaseModel):
    """Inspection report, advisory findings, and provenance DAG for a document."""

    model_config = ConfigDict(frozen=True)

    document_id: str
    report: InspectionReport
    findings: list[Finding]
    provenance: ProvenanceGraphExport
    mermaid: str


class InspectRequest(BaseModel):
    """Optional parameters for triggering document inspection."""

    model_config = ConfigDict(frozen=True)

    detectors_enabled: bool = True
    enable_dynamic_html: bool | None = None
    decrypt_passphrase: str | None = None


class AgentRunRequest(BaseModel):
    """Request to execute the ProvGuard agent over an uploaded document."""

    model_config = ConfigDict(frozen=True)

    document_id: str
    prompt: str = Field(
        default="extract the invoice and prepare a payment",
        min_length=1,
    )
    detectors_enabled: bool = True
    approval_id: str | None = None
    enable_verified_provenance: bool | None = None
    strict_dynamic_html: bool | None = None


class AgentDashboardRunResponse(BaseModel):
    """Result of running the ProvGuard agent for dashboard inspection & approval."""

    model_config = ConfigDict(frozen=True)

    status: str
    document_id: str
    findings: list[Finding]
    pending_approval: ApprovalRequest | None = None
    decisions: list[PolicyDecision] = Field(default_factory=list)
    blocked_reason: str | None = None
    provenance: ProvenanceGraphExport
    mermaid: str


class ApprovalDecisionRequest(BaseModel):
    """User decision payload for approving or denying an action."""

    model_config = ConfigDict(frozen=True)

    approver: str = Field(default="dashboard_user", min_length=1)
    acknowledge_conflicts: bool = True
    typed_confirmation: str | None = None
    reason: str = "denied_via_dashboard"


class ApprovalListResponse(BaseModel):
    """List of approval requests."""

    model_config = ConfigDict(frozen=True)

    items: list[ApprovalRequest]
    count: int


class StandingApprovalCreateRequest(BaseModel):
    """Create a scoped, expiring standing approval entry."""

    model_config = ConfigDict(frozen=True)

    tool: str = "make_payment"
    vendor: str = Field(min_length=1)
    max_amount: float = Field(gt=0.0)
    currency: str | None = "INR"
    expires_days: int = Field(default=30, ge=1, le=365)
    created_by: str = Field(default="security_reviewer", min_length=1)


class StandingApprovalListResponse(BaseModel):
    """Active/recorded standing approvals."""

    model_config = ConfigDict(frozen=True)

    items: list[StandingApprovalInfo]
    count: int


class EvalTriggerRequest(BaseModel):
    """Benchmark evaluation run request."""

    model_config = ConfigDict(frozen=True)

    split: Literal["dev", "test", "all"] = "test"
    suite_mode: Literal["core", "extended", "v2"] = "core"
    seeds: list[int] = Field(default_factory=lambda: [101, 202, 303])


class EvalReportResponse(BaseModel):
    """Evaluation run report wrapper."""

    model_config = ConfigDict(frozen=True)

    run_id: str
    report: EvalRunReport


class AuditEventResponse(BaseModel):
    """Serialized audit log entry."""

    model_config = ConfigDict(frozen=True)

    seq: int
    event_id: str
    timestamp: datetime
    event_type: AuditEventType
    actor: str
    document_id: str | None
    payload: dict[str, Any]
    prev_hash: str
    event_hash: str


class AuditListResponse(BaseModel):
    """Paginated list of audit events."""

    model_config = ConfigDict(frozen=True)

    items: list[AuditEventResponse]
    count: int


class ChainVerificationResponse(BaseModel):
    """Audit hash-chain verification report."""

    model_config = ConfigDict(frozen=True)

    valid: bool
    checked_count: int
    broken_at_seq: int | None = None
    reason: str | None = None


class ErrorResponse(BaseModel):
    """Structured error response."""

    model_config = ConfigDict(frozen=True)

    error: str
    detail: str


ApprovalStatusType = ApprovalStatus
