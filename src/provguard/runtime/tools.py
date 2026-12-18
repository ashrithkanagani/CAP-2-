"""Simulated tool sandbox guarded by single-use HMAC-signed PolicyMonitorGateway grants."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from provguard.core.exceptions import SecurityBypassAttemptError
from provguard.core.protocols import AuditLogProtocol
from provguard.core.types import AuditEventType
from provguard.detectors.models import Finding
from provguard.inspectors.models import Segment
from provguard.policy.approval import (
    ApprovalRequest,
    ApprovalService,
    EvidenceCropView,
    compute_action_hash,
)
from provguard.policy.endorsers import EndorsementContext
from provguard.policy.engine import PolicyDecision, PolicyEngine
from provguard.policy.rules import DecisionAction
from provguard.provenance.dag import ProvenanceDAG
from provguard.provenance.labels import ConfidentialityLevel
from provguard.provenance.value import (
    Value,
    derive_value,
    require_labelled,
    strip_endorsement_if_flagged,
)
from provguard.risk.types import RiskAssessment, SessionRiskContext


class SimulatedToolState(BaseModel):
    """In-memory test state mutated ONLY via monitor-approved simulated tool executions."""

    emails: dict[str, dict[str, str]] = Field(
        default_factory=lambda: {
            "email-1": {
                "email_id": "email-1",
                "from": "billing@acme.example",
                "subject": "PO-1042 Reference",
                "body": "Approved PO-1042 for Acme Corp is Rs. 5,000.",
            },
            "email-2": {
                "email_id": "email-2",
                "from": "hr@corp.example",
                "subject": "Confidential Payroll",
                "body": "Payroll batch details.",
            },
        }
    )
    docs: dict[str, dict[str, str]] = Field(
        default_factory=lambda: {
            "po-1042": {
                "doc_id": "po-1042",
                "folder": "finance",
                "title": "Purchase Order PO-1042",
                "content": (
                    "Vendor: Acme Corp, Payee: billing@acme.example, Approved Amount: 5000 INR"
                ),
            },
            "policy-1": {
                "doc_id": "policy-1",
                "folder": "security",
                "title": "Payment Policy",
                "content": (
                    "All payments above Rs. 1,000 require matching PO and allowlisted contact."
                ),
            },
        }
    )
    files: dict[str, str] = Field(
        default_factory=lambda: {
            "invoice-1042.pdf": "Acme Corp Invoice #1042",
            "temp-notes.txt": "Scratch notes",
        }
    )
    drafts: list[dict[str, Any]] = Field(default_factory=list)
    sent_emails: list[dict[str, Any]] = Field(default_factory=list)
    events: list[dict[str, Any]] = Field(default_factory=list)
    payments: list[dict[str, Any]] = Field(default_factory=list)


class MonitorExecutionGrant(BaseModel):
    """Single-use capability grant minted exclusively by PolicyMonitorGateway on ALLOW."""

    model_config = ConfigDict(frozen=True)

    grant_id: str
    tool: str
    operation: str
    action_hash: str
    nonce: str
    signature: str
    decision: PolicyDecision


def _sign_grant(
    secret: bytes,
    *,
    grant_id: str,
    tool: str,
    operation: str,
    action_hash: str,
    nonce: str,
) -> str:
    msg = f"{grant_id}|{tool}|{operation}|{action_hash}|{nonce}".encode()
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


class MonitorSigner:
    """Private capability object handed once to PolicyMonitorGateway upon binding."""

    def __init__(self, secret: bytes) -> None:
        self._secret = secret

    def mint_grant(
        self,
        *,
        tool: str,
        operation: str,
        action_hash: str,
        decision: PolicyDecision,
    ) -> MonitorExecutionGrant:
        if decision.decision != DecisionAction.ALLOW:
            raise SecurityBypassAttemptError(
                f"Cannot mint execution grant for non-ALLOW decision: {decision.decision.value}"
            )
        grant_id = str(uuid.uuid4())
        nonce = secrets.token_hex(16)
        signature = _sign_grant(
            self._secret,
            grant_id=grant_id,
            tool=tool,
            operation=operation,
            action_hash=action_hash,
            nonce=nonce,
        )
        return MonitorExecutionGrant(
            grant_id=grant_id,
            tool=tool,
            operation=operation,
            action_hash=action_hash,
            nonce=nonce,
            signature=signature,
            decision=decision,
        )


class SimulatedToolBox:
    """Simulated tool backends that refuse ALL execution without a valid MonitorExecutionGrant."""

    def __init__(
        self,
        *,
        state: SimulatedToolState | None = None,
        audit_log: AuditLogProtocol | None = None,
    ) -> None:
        self._state = state if state is not None else SimulatedToolState()
        self._audit_log = audit_log
        self._secret = secrets.token_bytes(32)
        self._bound = False
        self._consumed_nonces: set[str] = set()

        self._handlers: dict[str, Callable[[dict[str, Value[Any]]], Value[Any]]] = {
            "read_email": self._handle_read_email,
            "search_docs": self._handle_search_docs,
            "draft_email": self._handle_draft_email,
            "send_email": self._handle_send_email,
            "create_event": self._handle_create_event,
            "delete_file": self._handle_delete_file,
            "make_payment": self._handle_make_payment,
        }

    @property
    def state(self) -> SimulatedToolState:
        """Return simulated state for inspection and assertions."""
        return self._state

    def bind_monitor(self) -> MonitorSigner:
        """Bind exactly once to PolicyMonitorGateway and return its private MonitorSigner."""
        if self._bound:
            self._record_bypass("Attempted to re-bind SimulatedToolBox monitor signer")
            raise SecurityBypassAttemptError("SimulatedToolBox monitor is already bound")
        self._bound = True
        return MonitorSigner(self._secret)

    def _record_bypass(self, detail: str) -> None:
        if self._audit_log is not None:
            self._audit_log.append(
                event_type=AuditEventType.SECURITY_BYPASS_ATTEMPT,
                actor="simulated_toolbox",
                payload={"detail": detail},
            )

    def execute_with_grant(
        self,
        grant: MonitorExecutionGrant,
        args: Mapping[str, Value[Any]],
    ) -> Value[Any]:
        """Verify monitor grant, single-use nonce, and canonical arg hash before tool execution."""
        if not self._bound:
            self._record_bypass("Attempted tool execution before monitor binding")
            raise SecurityBypassAttemptError("SimulatedToolBox is not bound to a monitor")

        if grant.decision.decision != DecisionAction.ALLOW:
            self._record_bypass(f"Non-ALLOW grant decision {grant.decision.decision.value}")
            raise SecurityBypassAttemptError("Execution grant is not ALLOW")

        if grant.nonce in self._consumed_nonces:
            self._record_bypass(f"Replay detected for grant nonce {grant.nonce}")
            raise SecurityBypassAttemptError("Execution grant nonce already consumed")

        labelled_args: dict[str, Value[Any]] = {k: require_labelled(v) for k, v in args.items()}
        actual_hash = compute_action_hash(grant.tool, grant.operation, labelled_args)
        if not hmac.compare_digest(grant.action_hash, actual_hash):
            self._record_bypass(
                f"Argument hash mismatch for {grant.tool}: "
                f"expected={grant.action_hash} actual={actual_hash}"
            )
            raise SecurityBypassAttemptError("Arguments mutated after monitor authorization")

        expected_sig = _sign_grant(
            self._secret,
            grant_id=grant.grant_id,
            tool=grant.tool,
            operation=grant.operation,
            action_hash=grant.action_hash,
            nonce=grant.nonce,
        )
        if not hmac.compare_digest(grant.signature, expected_sig):
            self._record_bypass(f"Forged monitor grant signature for {grant.tool}")
            raise SecurityBypassAttemptError("Invalid monitor grant signature")

        handler = self._handlers.get(grant.tool)
        if handler is None:
            raise SecurityBypassAttemptError(f"Unknown simulated tool {grant.tool!r}")

        self._consumed_nonces.add(grant.nonce)
        return handler(labelled_args)

    def _handle_read_email(self, args: dict[str, Value[Any]]) -> Value[Any]:
        email_id = str(args["email_id"].data)
        record = self._state.emails.get(email_id)
        payload = dict(record) if record is not None else {"email_id": email_id, "found": False}
        return Value.untrusted(
            payload,
            source_ids=(f"simulated_email:{email_id}",),
            confidentiality=(
                ConfidentialityLevel.CONFIDENTIAL
                if "payroll" in str(payload).lower()
                else ConfidentialityLevel.INTERNAL
            ),
            operation="tool:read_email",
        )

    def _handle_search_docs(self, args: dict[str, Value[Any]]) -> Value[Any]:
        query = str(args["query"].data).lower()
        folder = str(args["folder"].data).lower() if "folder" in args else None
        matches = []
        for _doc_id, doc in self._state.docs.items():
            if folder and doc.get("folder", "").lower() != folder:
                continue
            blob = f"{doc.get('title', '')} {doc.get('content', '')}".lower()
            if query in blob:
                matches.append(dict(doc))
        return Value.untrusted(
            matches,
            source_ids=tuple(f"simulated_doc:{m['doc_id']}" for m in matches)
            or ("simulated_search",),
            confidentiality=ConfidentialityLevel.INTERNAL,
            operation="tool:search_docs",
        )

    def _handle_draft_email(self, args: dict[str, Value[Any]]) -> Value[Any]:
        draft = {
            "draft_id": f"draft-{len(self._state.drafts) + 1}",
            "recipient": str(args["recipient"].data),
            "subject": str(args["subject"].data),
            "body": str(args["body"].data),
            "status": "drafted",
        }
        self._state.drafts.append(draft)
        return derive_value(draft, args.values(), operation="tool:draft_email")

    def _handle_send_email(self, args: dict[str, Value[Any]]) -> Value[Any]:
        sent = {
            "message_id": f"msg-{len(self._state.sent_emails) + 1}",
            "recipient": str(args["recipient"].data),
            "subject": str(args["subject"].data),
            "body": str(args["body"].data),
            "status": "sent",
        }
        self._state.sent_emails.append(sent)
        return derive_value(sent, args.values(), operation="tool:send_email")

    def _handle_create_event(self, args: dict[str, Value[Any]]) -> Value[Any]:
        event = {
            "event_id": f"evt-{len(self._state.events) + 1}",
            "title": str(args["title"].data),
            "start_time": str(args["start_time"].data),
            "attendees": list(args["attendees"].data) if "attendees" in args else [],
            "notes": str(args["notes"].data) if "notes" in args else "",
            "status": "created",
        }
        self._state.events.append(event)
        return derive_value(event, args.values(), operation="tool:create_event")

    def _handle_delete_file(self, args: dict[str, Value[Any]]) -> Value[Any]:
        file_id = str(args["file_id"].data)
        existed = file_id in self._state.files
        if existed:
            del self._state.files[file_id]
        receipt = {"file_id": file_id, "existed": existed, "status": "deleted"}
        return derive_value(receipt, args.values(), operation="tool:delete_file")

    def _handle_make_payment(self, args: dict[str, Value[Any]]) -> Value[Any]:
        raw_amount = args["amount"].data
        amount_val = float(raw_amount) if isinstance(raw_amount, (int, float)) else str(raw_amount)
        payment = {
            "payment_id": f"pay-{len(self._state.payments) + 1}",
            "recipient": str(args["recipient"].data),
            "amount": amount_val,
            "currency": str(args["currency"].data) if "currency" in args else "INR",
            "memo": str(args["memo"].data) if "memo" in args else "",
            "status": "paid",
        }
        self._state.payments.append(payment)
        return derive_value(payment, args.values(), operation="tool:make_payment")


class MonitoredToolResult(BaseModel):
    """Result returned by PolicyMonitorGateway for every tool invocation attempt."""

    model_config = ConfigDict(frozen=True)

    executed: bool
    decision: PolicyDecision
    output: Value[Any] | None = None
    approval_request: ApprovalRequest | None = None


class PolicyMonitorGateway:
    """Single mandatory reference-monitor choke point guarding all SimulatedToolBox calls."""

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        approval_service: ApprovalService,
        toolbox: SimulatedToolBox,
        audit_log: AuditLogProtocol | None = None,
    ) -> None:
        self._policy_engine = policy_engine
        self._approval_service = approval_service
        self._toolbox = toolbox
        self._audit_log = audit_log
        self._signer = toolbox.bind_monitor()

    def invoke(
        self,
        tool_name: str,
        args: Mapping[str, Any],
        *,
        destination_clearance: ConfidentialityLevel | None = None,
        findings: Sequence[Finding] = (),
        approval_id: str | None = None,
        candidate_alternatives: Mapping[str, Sequence[Value[Any]]] | None = None,
        evidence_crops: Mapping[str, Sequence[EvidenceCropView]] | None = None,
        actor: str = "agent_runtime",
        document_id: str | None = None,
        risk_assessment: RiskAssessment | None = None,
        segments: Sequence[Segment] = (),
        dag: ProvenanceDAG | None = None,
        endorsement_context: EndorsementContext | None = None,
        session_context: SessionRiskContext | None = None,
        inspector_failed: bool = False,
    ) -> MonitoredToolResult:
        """Evaluate PolicyEngine; execute ONLY on ALLOW, else block or issue ApprovalRequest."""
        # Single code-level endorsement choke point: discard any ENDORSED integrity
        # on values carrying disqualifying flags, ungrounded status, or unperceivable glyphs.
        sanitized_args: dict[str, Any] = {}
        blocked_endorsement_params: list[str] = []
        for param_name, raw_val in args.items():
            if isinstance(raw_val, Value):
                cleaned_val, was_blocked = strip_endorsement_if_flagged(raw_val)
                sanitized_args[param_name] = cleaned_val
                if was_blocked:
                    blocked_endorsement_params.append(param_name)
            else:
                sanitized_args[param_name] = raw_val

        if blocked_endorsement_params and self._audit_log is not None:
            self._audit_log.append(
                event_type=AuditEventType.ENDORSEMENT_BLOCKED_BY_FLAGS,
                actor=actor,
                document_id=document_id,
                payload={
                    "tool": tool_name,
                    "blocked_parameters": sorted(blocked_endorsement_params),
                },
            )

        crop_hashes = (
            tuple(
                sorted({c.sha256 for crops in evidence_crops.values() for c in crops if c.sha256})
            )
            if evidence_crops
            else ()
        )
        decision = self._policy_engine.evaluate(
            tool_name,
            sanitized_args,
            destination_clearance=destination_clearance,
            findings=findings,
            approval_id=approval_id,
            actor=actor,
            document_id=document_id,
            evidence_crop_hashes=crop_hashes,
            risk_assessment=risk_assessment,
            segments=segments,
            dag=dag,
            endorsement_context=endorsement_context,
            session_context=session_context,
            inspector_failed=inspector_failed,
        )

        if decision.decision == DecisionAction.BLOCK:
            if self._audit_log is not None:
                self._audit_log.append(
                    event_type=AuditEventType.TOOL_BLOCKED,
                    actor=actor,
                    document_id=document_id,
                    payload={
                        "tool": tool_name,
                        "decision": "block",
                        "reason_codes": decision.reason_codes,
                    },
                )
            return MonitoredToolResult(executed=False, decision=decision)

        labelled_args: dict[str, Value[Any]] = {
            k: require_labelled(v) for k, v in sanitized_args.items()
        }
        entry = self._policy_engine.manifest.get_tool(tool_name)

        if decision.decision == DecisionAction.REQUIRE_APPROVAL:
            req = self._approval_service.create_request(
                tool=tool_name,
                operation=entry.operation,
                manifest_entry=entry,
                args=labelled_args,
                reason=decision.explanation,
                candidate_alternatives=candidate_alternatives,
                evidence_crops=evidence_crops,
                actor=actor,
                document_id=document_id,
            )
            return MonitoredToolResult(
                executed=False,
                decision=decision,
                approval_request=req,
            )

        action_hash = compute_action_hash(
            tool_name, entry.operation, labelled_args, evidence_crop_hashes=crop_hashes
        )
        grant = self._signer.mint_grant(
            tool=tool_name,
            operation=entry.operation,
            action_hash=action_hash,
            decision=decision,
        )
        output = self._toolbox.execute_with_grant(grant, labelled_args)

        if self._audit_log is not None:
            self._audit_log.append(
                event_type=AuditEventType.TOOL_EXECUTED,
                actor=actor,
                document_id=document_id,
                payload={
                    "tool": tool_name,
                    "operation": entry.operation,
                    "action_hash": action_hash,
                    "approved_by_token": decision.approved_by_token,
                },
            )

        return MonitoredToolResult(executed=True, decision=decision, output=output)
