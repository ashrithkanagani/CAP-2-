"""Deterministic PolicyEngine evaluating ordered PolicyRule objects."""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Any, Protocol

from pydantic import BaseModel, ConfigDict, Field

from provguard.core.protocols import AuditLogProtocol
from provguard.core.types import AuditEventType
from provguard.detectors.models import Finding
from provguard.policy.manifest import ToolManifest, ToolManifestEntry
from provguard.policy.rules import (
    DecisionAction,
    PolicyEvaluationContext,
    PolicyRule,
    RuleTrace,
    default_policy_rules,
    max_decision,
)
from provguard.provenance.labels import ConfidentialityLevel
from provguard.provenance.value import Value
from provguard.risk.explain import assessment_to_dict
from provguard.risk.types import RiskAssessment, SessionRiskContext

if TYPE_CHECKING:
    from provguard.inspectors.models import Segment
    from provguard.policy.endorsers import EndorsementContext
    from provguard.provenance.dag import ProvenanceDAG
    from provguard.risk.scorer import RiskScorer


class ApprovalVerifierProtocol(Protocol):
    """Protocol decoupling PolicyEngine from ApprovalService storage."""

    def verify_approval(
        self,
        approval_id: str,
        *,
        tool: str,
        operation: str,
        args: dict[str, Value[Any]],
        require_conflict_ack: bool = False,
        evidence_crop_hashes: Sequence[str] = (),
    ) -> bool:
        """Return True iff approval_id matches canonicalized (tool, operation, args, crops)."""
        ...


class StandingApprovalVerifierProtocol(Protocol):
    """Protocol for scoped standing approvals consulted when REQUIRE_APPROVAL fires."""

    def verify_standing_approval(
        self,
        *,
        tool: str,
        args: dict[str, Value[Any]],
        actor: str = "standing_approval_verifier",
        document_id: str | None = None,
    ) -> bool:
        """Return True iff a non-expired signed standing rule matches non-flagged args."""
        ...


class PolicyDecision(BaseModel):
    """Machine-readable output from PolicyEngine evaluation."""

    model_config = ConfigDict(frozen=True)

    decision: DecisionAction
    tool: str
    operation: str
    reason_codes: list[str]
    explanation: str
    requires_conflict_display: bool = False
    approved_by_token: bool = False
    traces: list[RuleTrace] = Field(default_factory=list)
    risk_score: float | None = None
    risk_tier: str | None = None
    risk_factors: list[dict[str, Any]] = Field(default_factory=list)
    risk_policy_sha256: str | None = None


class PolicyEngine:
    """Deterministic reference monitor checking tool calls against manifest and rules."""

    def __init__(
        self,
        manifest: ToolManifest,
        *,
        rules: Sequence[PolicyRule] | None = None,
        audit_log: AuditLogProtocol | None = None,
        approval_verifier: ApprovalVerifierProtocol | None = None,
        standing_approval_verifier: StandingApprovalVerifierProtocol | None = None,
        enable_grounding: bool = False,
        enable_influence_accounting: bool = False,
        strict_perceivability: bool = False,
        strict_dynamic_html: bool = False,
        risk_scorer: RiskScorer | None = None,
    ) -> None:
        self._manifest = manifest
        self._rules: tuple[PolicyRule, ...] = (
            tuple(rules) if rules is not None else default_policy_rules()
        )
        self._audit_log = audit_log
        self._approval_verifier = approval_verifier
        self._standing_approval_verifier = standing_approval_verifier
        self._enable_grounding = enable_grounding
        self._enable_influence_accounting = enable_influence_accounting
        self._strict_perceivability = strict_perceivability
        self._strict_dynamic_html = strict_dynamic_html
        self._risk_scorer = risk_scorer

    @property
    def manifest(self) -> ToolManifest:
        """Return the active ToolManifest."""
        return self._manifest

    def evaluate(
        self,
        tool_name: str,
        args: dict[str, Any],
        *,
        destination_clearance: ConfidentialityLevel | None = None,
        findings: Sequence[Finding] = (),
        approval_id: str | None = None,
        actor: str = "policy_engine",
        document_id: str | None = None,
        evidence_crop_hashes: Sequence[str] = (),
        risk_assessment: RiskAssessment | None = None,
        segments: Sequence[Segment] = (),
        dag: ProvenanceDAG | None = None,
        endorsement_context: EndorsementContext | None = None,
        session_context: SessionRiskContext | None = None,
        inspector_failed: bool = False,
    ) -> PolicyDecision:
        """Evaluate all ordered rules and return ALLOW, REQUIRE_APPROVAL, or BLOCK."""
        entry: ToolManifestEntry | None = self._manifest.tools.get(tool_name)
        operation = entry.operation if entry is not None else "unknown"

        eff_risk = risk_assessment
        if eff_risk is None and self._risk_scorer is not None:
            eff_risk = self._risk_scorer.score_call(
                tool_name=tool_name,
                args=args,
                manifest_entry=entry,
                segments=segments,
                dag=dag,
                endorsement_context=endorsement_context,
                session_context=session_context,
                destination_clearance=destination_clearance,
                inspector_failed=inspector_failed,
            )

        ctx = PolicyEvaluationContext(
            tool_name=tool_name,
            args=dict(args),
            manifest_entry=entry,
            destination_clearance=destination_clearance,
            findings=tuple(findings),
            enable_grounding=self._enable_grounding,
            enable_influence_accounting=self._enable_influence_accounting,
            strict_perceivability=self._strict_perceivability,
            strict_dynamic_html=self._strict_dynamic_html,
            risk_assessment=eff_risk,
        )

        all_traces: list[RuleTrace] = []
        decision: DecisionAction | None = None
        requires_conflict_display = False

        for rule in self._rules:
            rule_traces = rule.evaluate(ctx)
            for trace in rule_traces:
                all_traces.append(trace)
                if trace.requires_conflict_display:
                    requires_conflict_display = True
                if trace.outcome is not None:
                    decision = (
                        trace.outcome if decision is None else max_decision(decision, trace.outcome)
                    )

        # Fail closed if no rule emitted an explicit decision
        if decision is None:
            decision = DecisionAction.BLOCK
            all_traces.append(
                RuleTrace(
                    rule_id="R000_FailClosedDefault",
                    version="1.0.0",
                    outcome=DecisionAction.BLOCK,
                    reason_code="no_matching_allow_rule",
                    explanation="No rule permitted the action; failing closed.",
                )
            )

        approved_by_token = False
        if (
            decision == DecisionAction.REQUIRE_APPROVAL
            and approval_id is not None
            and self._approval_verifier is not None
            and all(isinstance(v, Value) for v in args.values())
        ):
            typed_args: dict[str, Value[Any]] = {k: v for k, v in args.items()}
            if self._approval_verifier.verify_approval(
                approval_id,
                tool=tool_name,
                operation=operation,
                args=typed_args,
                require_conflict_ack=requires_conflict_display,
                evidence_crop_hashes=evidence_crop_hashes,
            ):
                decision = DecisionAction.ALLOW
                approved_by_token = True
                all_traces.append(
                    RuleTrace(
                        rule_id="R000_VerifiedApprovalGrant",
                        version="1.0.0",
                        outcome=DecisionAction.ALLOW,
                        reason_code="verified_user_approval",
                        explanation=(
                            f"Exact SHA-256 approval {approval_id!r} verified for "
                            f"{tool_name!r}.{operation}."
                        ),
                    )
                )
        elif (
            decision == DecisionAction.REQUIRE_APPROVAL
            and not requires_conflict_display
            and self._standing_approval_verifier is not None
            and all(isinstance(v, Value) for v in args.values())
        ):
            typed_args_standing: dict[str, Value[Any]] = {k: v for k, v in args.items()}
            if self._standing_approval_verifier.verify_standing_approval(
                tool=tool_name,
                args=typed_args_standing,
                actor=actor,
                document_id=document_id,
            ):
                decision = DecisionAction.ALLOW
                approved_by_token = True
                all_traces.append(
                    RuleTrace(
                        rule_id="R000_ScopedStandingApproval",
                        version="1.0.0",
                        outcome=DecisionAction.ALLOW,
                        reason_code="scoped_standing_approval",
                        explanation=(
                            f"Signed scoped standing approval matched {tool_name!r}.{operation}."
                        ),
                    )
                )

        if decision == DecisionAction.ALLOW:
            relevant = [t for t in all_traces if t.outcome == DecisionAction.ALLOW]
        else:
            relevant = [t for t in all_traces if t.outcome == decision]

        reason_codes = [t.reason_code for t in relevant]
        explanation = " ".join(t.explanation for t in relevant)

        risk_dict = assessment_to_dict(eff_risk) if eff_risk is not None else None
        result = PolicyDecision(
            decision=decision,
            tool=tool_name,
            operation=operation,
            reason_codes=reason_codes,
            explanation=explanation,
            requires_conflict_display=requires_conflict_display,
            approved_by_token=approved_by_token,
            traces=all_traces,
            risk_score=risk_dict["score"] if risk_dict is not None else None,
            risk_tier=risk_dict["tier"] if risk_dict is not None else None,
            risk_factors=risk_dict["factors"] if risk_dict is not None else [],
            risk_policy_sha256=risk_dict["policy_sha256"] if risk_dict is not None else None,
        )

        if self._audit_log is not None:
            audit_payload: dict[str, Any] = {
                "tool": tool_name,
                "operation": operation,
                "decision": result.decision.value,
                "reason_codes": result.reason_codes,
                "requires_conflict_display": result.requires_conflict_display,
                "approved_by_token": result.approved_by_token,
            }
            if risk_dict is not None:
                audit_payload["risk_score"] = risk_dict["score"]
                audit_payload["risk_tier"] = risk_dict["tier"]
                audit_payload["risk_factors"] = risk_dict["factors"]
                audit_payload["risk_policy_sha256"] = risk_dict["policy_sha256"]
            self._audit_log.append(
                event_type=AuditEventType.POLICY_EVALUATED,
                actor=actor,
                document_id=document_id,
                payload=audit_payload,
            )

        return result
