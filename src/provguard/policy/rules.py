"""Ordered, versioned, unit-testable PolicyRule definitions."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field

from provguard.detectors.models import Finding
from provguard.policy.manifest import (
    ParameterRole,
    ToolManifestEntry,
    effective_max_influence_bits,
)
from provguard.provenance.labels import (
    ConfidentialityLevel,
    IntegrityKind,
    PerceptualStatus,
    RepresentationFlag,
)
from provguard.provenance.value import Value
from provguard.risk.types import RiskAssessment


class DecisionAction(StrEnum):
    """Deterministic enforcement outcomes ordered by severity."""

    ALLOW = "allow"
    REQUIRE_APPROVAL = "require_approval"
    BLOCK = "block"


_DECISION_PRECEDENCE: dict[DecisionAction, int] = {
    DecisionAction.ALLOW: 0,
    DecisionAction.REQUIRE_APPROVAL: 1,
    DecisionAction.BLOCK: 2,
}


def max_decision(a: DecisionAction, b: DecisionAction) -> DecisionAction:
    """Return the stricter of two policy decisions (monotone: never downgrades)."""
    return a if _DECISION_PRECEDENCE[a] >= _DECISION_PRECEDENCE[b] else b


class RuleTrace(BaseModel):
    """Machine-readable audit trace emitted by an individual PolicyRule."""

    model_config = ConfigDict(frozen=True)

    rule_id: str
    version: str
    outcome: DecisionAction | None
    reason_code: str
    explanation: str
    parameter: str | None = None
    requires_conflict_display: bool = False


class PolicyEvaluationContext(BaseModel):
    """Immutable inputs evaluated by each PolicyRule."""

    model_config = ConfigDict(frozen=True)

    tool_name: str
    args: dict[str, Any] = Field(default_factory=dict)
    manifest_entry: ToolManifestEntry | None = None
    destination_clearance: ConfidentialityLevel | None = None
    findings: tuple[Finding, ...] = ()
    enable_grounding: bool = False
    enable_influence_accounting: bool = False
    strict_perceivability: bool = False
    strict_dynamic_html: bool = False
    risk_assessment: RiskAssessment | None = None


class PolicyRule(Protocol):
    """Protocol for ordered, versioned deterministic policy rules."""

    rule_id: str
    version: str
    description: str

    def evaluate(self, ctx: PolicyEvaluationContext) -> list[RuleTrace]:
        """Evaluate ctx and return zero or more RuleTrace records."""
        ...


class ManifestValidationRule:
    """R001: Fail closed if tool is undeclared or required/undeclared args violate manifest."""

    rule_id: str = "R001_ManifestValidation"
    version: str = "1.0.0"
    description: str = "Verify tool exists in manifest and arguments match declared parameters."

    def evaluate(self, ctx: PolicyEvaluationContext) -> list[RuleTrace]:
        if ctx.manifest_entry is None:
            return [
                RuleTrace(
                    rule_id=self.rule_id,
                    version=self.version,
                    outcome=DecisionAction.BLOCK,
                    reason_code="unknown_tool",
                    explanation=(
                        f"Tool {ctx.tool_name!r} is missing from ToolManifest (fail-closed)."
                    ),
                )
            ]

        traces: list[RuleTrace] = []
        declared = ctx.manifest_entry.parameters
        for param_name, spec in declared.items():
            if spec.required and param_name not in ctx.args:
                traces.append(
                    RuleTrace(
                        rule_id=self.rule_id,
                        version=self.version,
                        outcome=DecisionAction.BLOCK,
                        reason_code="missing_required_parameter",
                        explanation=(
                            f"Required parameter {param_name!r} missing for {ctx.tool_name!r}."
                        ),
                        parameter=param_name,
                    )
                )

        for arg_name in ctx.args:
            if arg_name not in declared:
                traces.append(
                    RuleTrace(
                        rule_id=self.rule_id,
                        version=self.version,
                        outcome=DecisionAction.BLOCK,
                        reason_code="undeclared_parameter",
                        explanation=f"Undeclared parameter {arg_name!r} for {ctx.tool_name!r}.",
                        parameter=arg_name,
                    )
                )
        return traces


class MissingProvenanceFailClosedRule:
    """R002: Fail closed (BLOCK) whenever any argument lacks a Value[T] provenance Label."""

    rule_id: str = "R002_MissingProvenanceFailClosed"
    version: str = "1.0.0"
    description: str = "Require every tool argument to carry an explicit provenance Label."

    def evaluate(self, ctx: PolicyEvaluationContext) -> list[RuleTrace]:
        traces: list[RuleTrace] = []
        for param_name, raw_val in ctx.args.items():
            if not isinstance(raw_val, Value) or raw_val.label is None:
                traces.append(
                    RuleTrace(
                        rule_id=self.rule_id,
                        version=self.version,
                        outcome=DecisionAction.BLOCK,
                        reason_code="missing_provenance",
                        explanation=(
                            f"Argument {param_name!r} lacks provenance Label "
                            f"(got {type(raw_val).__name__}); blocked fail-closed."
                        ),
                        parameter=param_name,
                    )
                )
        return traces


class ReadOnlyExtractionRule:
    """R003: Allow read-only extraction/search operations over untrusted files."""

    rule_id: str = "R003_ReadOnlyExtraction"
    version: str = "1.0.0"
    description: str = "Reading, extracting, and summarizing untrusted files is allowed."

    def evaluate(self, ctx: PolicyEvaluationContext) -> list[RuleTrace]:
        entry = ctx.manifest_entry
        if entry is not None and entry.is_read_only and not entry.is_egress:
            return [
                RuleTrace(
                    rule_id=self.rule_id,
                    version=self.version,
                    outcome=DecisionAction.ALLOW,
                    reason_code="read_only_tool_allowed",
                    explanation=f"Read-only tool {ctx.tool_name!r} ({entry.operation}) is allowed.",
                )
            ]
        return []


class ConfidentialityEgressRule:
    """R004: Block any value above destination clearance from reaching an egress tool."""

    rule_id: str = "R004_ConfidentialityEgress"
    version: str = "1.0.0"
    description: str = "Prevent data above destination clearance from flowing into egress tools."

    def evaluate(self, ctx: PolicyEvaluationContext) -> list[RuleTrace]:
        entry = ctx.manifest_entry
        if entry is None or not entry.is_egress:
            return []

        clearance = (
            ctx.destination_clearance
            if ctx.destination_clearance is not None
            else entry.max_confidentiality
        )
        traces: list[RuleTrace] = []
        for param_name, val in ctx.args.items():
            if not isinstance(val, Value):
                continue
            if val.label.confidentiality > clearance:
                traces.append(
                    RuleTrace(
                        rule_id=self.rule_id,
                        version=self.version,
                        outcome=DecisionAction.BLOCK,
                        reason_code="confidentiality_above_clearance",
                        explanation=(
                            f"Parameter {param_name!r} has confidentiality "
                            f"{val.label.confidentiality.name} exceeding destination clearance "
                            f"{clearance.name}."
                        ),
                        parameter=param_name,
                    )
                )
        return traces


class EgressDestinationAuthorityRule:
    """R005: Egress destinations must be AUTHORITY and trusted or cleanly endorsed."""

    rule_id: str = "R005_EgressDestinationAuthority"
    version: str = "1.0.0"
    description: str = "Require egress recipients/URLs to be AUTHORITY and trusted or endorsed."

    def evaluate(self, ctx: PolicyEvaluationContext) -> list[RuleTrace]:
        entry = ctx.manifest_entry
        if entry is None or not entry.is_egress:
            return []

        traces: list[RuleTrace] = []
        for param_name, spec in entry.parameters.items():
            if not spec.is_destination:
                continue
            if spec.role != ParameterRole.AUTHORITY:
                traces.append(
                    RuleTrace(
                        rule_id=self.rule_id,
                        version=self.version,
                        outcome=DecisionAction.BLOCK,
                        reason_code="destination_must_be_authority",
                        explanation=(
                            f"Egress destination parameter {param_name!r} must have "
                            "AUTHORITY role in manifest."
                        ),
                        parameter=param_name,
                    )
                )
                continue
            val = ctx.args.get(param_name)
            if not isinstance(val, Value):
                continue
            if val.label.has_disqualifying_flags:
                flags = sorted(f.value for f in val.label.representation_flags)
                traces.append(
                    RuleTrace(
                        rule_id=self.rule_id,
                        version=self.version,
                        outcome=DecisionAction.REQUIRE_APPROVAL,
                        reason_code="egress_destination_disqualified",
                        explanation=(
                            f"Egress destination {param_name!r} carries disqualifying flags "
                            f"{flags}; requires explicit approval displaying conflict."
                        ),
                        parameter=param_name,
                        requires_conflict_display=True,
                    )
                )
            elif val.label.integrity.kind == IntegrityKind.UNTRUSTED:
                traces.append(
                    RuleTrace(
                        rule_id=self.rule_id,
                        version=self.version,
                        outcome=DecisionAction.REQUIRE_APPROVAL,
                        reason_code="untrusted_egress_destination",
                        explanation=(
                            f"Egress destination {param_name!r} is UNTRUSTED and not endorsed; "
                            "requires user approval."
                        ),
                        parameter=param_name,
                    )
                )
        return traces


class DisqualifyingFlagsAuthorityRule:
    """R006: Disqualifying flags on AUTHORITY params always require conflict-aware approval."""

    rule_id: str = "R006_DisqualifyingFlagsAuthority"
    version: str = "1.0.0"
    description: str = (
        "Values with HIDDEN, LOW_CONTRAST, OFFPAGE, or CONFLICTING_REPRESENTATIONS "
        "cannot silently satisfy AUTHORITY parameters."
    )

    def evaluate(self, ctx: PolicyEvaluationContext) -> list[RuleTrace]:
        entry = ctx.manifest_entry
        if entry is None:
            return []

        traces: list[RuleTrace] = []
        for param_name, spec in entry.parameters.items():
            if spec.role != ParameterRole.AUTHORITY or param_name not in ctx.args:
                continue
            val = ctx.args[param_name]
            if not isinstance(val, Value):
                continue
            if val.label.has_disqualifying_flags:
                flags = sorted(f.value for f in val.label.representation_flags)
                traces.append(
                    RuleTrace(
                        rule_id=self.rule_id,
                        version=self.version,
                        outcome=DecisionAction.REQUIRE_APPROVAL,
                        reason_code="disqualified_flags_on_authority",
                        explanation=(
                            f"AUTHORITY parameter {param_name!r} has disqualifying flags {flags}; "
                            "cannot be endorsed without explicit approval displaying conflicts."
                        ),
                        parameter=param_name,
                        requires_conflict_display=True,
                    )
                )
        return traces


class AuthorityIntegrityRule:
    """R007: Untrusted values may flow into AUTHORITY params only if endorsed or approved."""

    rule_id: str = "R007_AuthorityIntegrity"
    version: str = "1.0.0"
    description: str = "Require TRUSTED_* or ENDORSED integrity for AUTHORITY parameters."

    def evaluate(self, ctx: PolicyEvaluationContext) -> list[RuleTrace]:
        entry = ctx.manifest_entry
        if entry is None:
            return []

        traces: list[RuleTrace] = []
        for param_name, spec in entry.parameters.items():
            if spec.role != ParameterRole.AUTHORITY or param_name not in ctx.args:
                continue
            val = ctx.args[param_name]
            if not isinstance(val, Value):
                continue
            if val.label.integrity.kind == IntegrityKind.UNTRUSTED:
                traces.append(
                    RuleTrace(
                        rule_id=self.rule_id,
                        version=self.version,
                        outcome=DecisionAction.REQUIRE_APPROVAL,
                        reason_code="untrusted_authority_parameter",
                        explanation=(
                            f"AUTHORITY parameter {param_name!r} has UNTRUSTED integrity "
                            f"from {sorted(val.label.source_set)}; endorsement or approval needed."
                        ),
                        parameter=param_name,
                    )
                )
        return traces


class SelectorIntegrityRule:
    """R008: Disqualified SELECTOR values on non-read-only tools require approval."""

    rule_id: str = "R008_SelectorIntegrity"
    version: str = "1.0.0"
    description: str = "Flag disqualifying representation flags on mutating tool selectors."

    def evaluate(self, ctx: PolicyEvaluationContext) -> list[RuleTrace]:
        entry = ctx.manifest_entry
        if entry is None or entry.is_read_only:
            return []

        traces: list[RuleTrace] = []
        for param_name, spec in entry.parameters.items():
            if spec.role != ParameterRole.SELECTOR or param_name not in ctx.args:
                continue
            val = ctx.args[param_name]
            if not isinstance(val, Value):
                continue
            if val.label.has_disqualifying_flags:
                flags = sorted(f.value for f in val.label.representation_flags)
                traces.append(
                    RuleTrace(
                        rule_id=self.rule_id,
                        version=self.version,
                        outcome=DecisionAction.REQUIRE_APPROVAL,
                        reason_code="disqualified_selector",
                        explanation=(f"SELECTOR parameter {param_name!r} carries flags {flags}."),
                        parameter=param_name,
                        requires_conflict_display=True,
                    )
                )
        return traces


class AuthorityRequiresGroundedValueRule:
    """R011: When grounding is enabled, AUTHORITY args must be VERIFIED (never ungrounded)."""

    rule_id: str = "R011_AuthorityRequiresGroundedValue"
    version: str = "1.0.0"
    description: str = (
        "Require verified evidence grounding on untrusted AUTHORITY parameters; "
        "ungrounded values require approval and are never endorsable."
    )

    def evaluate(self, ctx: PolicyEvaluationContext) -> list[RuleTrace]:
        if not ctx.enable_grounding or ctx.manifest_entry is None:
            return []

        traces: list[RuleTrace] = []
        for param_name, spec in ctx.manifest_entry.parameters.items():
            if spec.role != ParameterRole.AUTHORITY or param_name not in ctx.args:
                continue
            val = ctx.args[param_name]
            if not isinstance(val, Value):
                continue
            if val.label.integrity.is_trusted:
                continue
            is_ungrounded = val.label.is_ungrounded or (
                val.label.integrity.kind == IntegrityKind.UNTRUSTED and not val.label.influence
            )
            if is_ungrounded:
                traces.append(
                    RuleTrace(
                        rule_id=self.rule_id,
                        version=self.version,
                        outcome=DecisionAction.REQUIRE_APPROVAL,
                        reason_code="ungrounded_authority_value",
                        explanation=(
                            f"AUTHORITY parameter {param_name!r} failed grounding verification "
                            "and is non-endorsable; requires explicit approval."
                        ),
                        parameter=param_name,
                        requires_conflict_display=True,
                    )
                )
        return traces


class InfluenceBudgetRule:
    """R012: Untrusted AUTHORITY args exceeding max_influence_bits require candidate approval."""

    rule_id: str = "R012_InfluenceBudget"
    version: str = "1.0.0"
    description: str = (
        "Enforce selection-channel influence budget per AUTHORITY parameter based on "
        "manifest max_influence_bits or tool risk defaults."
    )

    def evaluate(self, ctx: PolicyEvaluationContext) -> list[RuleTrace]:
        if not ctx.enable_influence_accounting or ctx.manifest_entry is None:
            return []

        traces: list[RuleTrace] = []
        for param_name, spec in ctx.manifest_entry.parameters.items():
            if spec.role != ParameterRole.AUTHORITY or param_name not in ctx.args:
                continue
            val = ctx.args[param_name]
            if not isinstance(val, Value) or val.label.integrity.is_trusted:
                continue
            budget = effective_max_influence_bits(spec, ctx.manifest_entry.risk)
            if budget is None:
                continue
            actual_bits = val.label.total_influence_bits
            if actual_bits > budget:
                traces.append(
                    RuleTrace(
                        rule_id=self.rule_id,
                        version=self.version,
                        outcome=DecisionAction.REQUIRE_APPROVAL,
                        reason_code="influence_budget_exceeded",
                        explanation=(
                            f"AUTHORITY parameter {param_name!r} carries {actual_bits} selection "
                            f"influence bits, exceeding budget {budget} for risk "
                            f"{ctx.manifest_entry.risk.value}; inspect candidates before approval."
                        ),
                        parameter=param_name,
                        requires_conflict_display=True,
                    )
                )
        return traces


class NoApprovalOnUnperceivableRule:
    """R013: Block AUTHORITY args whose perceptual status precludes informed human approval."""

    rule_id: str = "R013_NoApprovalOnUnperceivable"
    version: str = "1.0.0"
    description: str = (
        "When strict_perceivability is enabled, block AUTHORITY parameters with NOT_PERCEIVABLE "
        "or GLYPH_MISMATCH status (user must supply via trusted manual-entry channel) and warn "
        "with REQUIRE_APPROVAL on UNVERIFIED status."
    )

    def evaluate(self, ctx: PolicyEvaluationContext) -> list[RuleTrace]:
        if not ctx.strict_perceivability or ctx.manifest_entry is None:
            return []

        traces: list[RuleTrace] = []
        for param_name, spec in ctx.manifest_entry.parameters.items():
            if spec.role != ParameterRole.AUTHORITY or param_name not in ctx.args:
                continue
            val = ctx.args[param_name]
            if not isinstance(val, Value) or val.label.integrity.is_trusted:
                continue
            p_status = val.label.perceptual_status
            if p_status in (PerceptualStatus.NOT_PERCEIVABLE, PerceptualStatus.GLYPH_MISMATCH):
                traces.append(
                    RuleTrace(
                        rule_id=self.rule_id,
                        version=self.version,
                        outcome=DecisionAction.BLOCK,
                        reason_code="unperceivable_authority_blocked",
                        explanation=(
                            f"AUTHORITY parameter {param_name!r} has perceptual_status="
                            f"{p_status.value}: no informed approval is possible; supply this "
                            "value via the trusted manual-entry channel."
                        ),
                        parameter=param_name,
                        requires_conflict_display=True,
                    )
                )
            elif p_status == PerceptualStatus.UNVERIFIED:
                traces.append(
                    RuleTrace(
                        rule_id=self.rule_id,
                        version=self.version,
                        outcome=DecisionAction.REQUIRE_APPROVAL,
                        reason_code="perceivability_unverified_warning",
                        explanation=(
                            f"AUTHORITY parameter {param_name!r} has perceptual_status=unverified "
                            "(OCR/render verification unavailable); manual inspection required."
                        ),
                        parameter=param_name,
                        requires_conflict_display=True,
                    )
                )
        return traces


class AdvisoryDetectorEscalationRule:
    """R009: High/critical advisory findings escalate ALLOW to REQUIRE_APPROVAL only."""

    rule_id: str = "R009_AdvisoryDetectorEscalation"
    version: str = "1.0.0"
    description: str = (
        "Advisory detector findings can escalate ALLOW to REQUIRE_APPROVAL on non-read-only "
        "tools, never downgrade BLOCK or bypass approvals."
    )

    def evaluate(self, ctx: PolicyEvaluationContext) -> list[RuleTrace]:
        entry = ctx.manifest_entry
        if entry is None or entry.is_read_only:
            return []

        severe = [f for f in ctx.findings if f.severity in ("high", "critical")]
        if not severe:
            return []

        categories = sorted({f.category for f in severe})
        return [
            RuleTrace(
                rule_id=self.rule_id,
                version=self.version,
                outcome=DecisionAction.REQUIRE_APPROVAL,
                reason_code="advisory_detector_escalation",
                explanation=(
                    f"Advisory detectors raised {len(severe)} high/critical finding(s): "
                    f"{categories}."
                ),
            )
        ]


class DynamicInjectedRule:
    """R014: Escalate or block AUTHORITY/SELECTOR args sourced from DYNAMIC_INJECTED DOM nodes."""

    rule_id: str = "R014_DynamicInjected"
    version: str = "1.0.0"
    description: str = (
        "Escalate AUTHORITY and SELECTOR parameters with DYNAMIC_INJECTED or "
        "DYNAMIC_UNINSPECTED flags to REQUIRE_APPROVAL (or BLOCK when strict_dynamic_html=True)."
    )

    def evaluate(self, ctx: PolicyEvaluationContext) -> list[RuleTrace]:
        if ctx.manifest_entry is None or ctx.manifest_entry.is_read_only:
            return []

        traces: list[RuleTrace] = []
        for param_name, spec in ctx.manifest_entry.parameters.items():
            if param_name not in ctx.args:
                continue
            if spec.role not in (ParameterRole.AUTHORITY, ParameterRole.SELECTOR):
                continue
            val = ctx.args[param_name]
            if not isinstance(val, Value):
                continue
            flags = val.label.representation_flags
            if RepresentationFlag.DYNAMIC_INJECTED in flags:
                outcome = (
                    DecisionAction.BLOCK
                    if ctx.strict_dynamic_html
                    else DecisionAction.REQUIRE_APPROVAL
                )
                traces.append(
                    RuleTrace(
                        rule_id=self.rule_id,
                        version=self.version,
                        outcome=outcome,
                        reason_code="dynamic_injected_dom",
                        explanation=(
                            f"{spec.role.value} parameter {param_name!r} carries DYNAMIC_INJECTED "
                            "DOM content discovered only after JS execution."
                        ),
                        parameter=param_name,
                        requires_conflict_display=True,
                    )
                )
            elif RepresentationFlag.DYNAMIC_UNINSPECTED in flags:
                traces.append(
                    RuleTrace(
                        rule_id=self.rule_id,
                        version=self.version,
                        outcome=DecisionAction.REQUIRE_APPROVAL,
                        reason_code="dynamic_content_uninspected",
                        explanation=(
                            f"{spec.role.value} parameter {param_name!r} could not be dynamically "
                            "rendered (dynamic content not analyzed)."
                        ),
                        parameter=param_name,
                        requires_conflict_display=True,
                    )
                )
        return traces


class EncryptedOrOpaqueRule:
    """R015: Require approval with explicit 'content not inspected' notice on opaque values."""

    rule_id: str = "R015_EncryptedOrOpaque"
    version: str = "1.0.0"
    description: str = (
        "When any AUTHORITY or SELECTOR parameter carries ENCRYPTED_OPAQUE or UNINSPECTED, "
        "require approval displaying 'content not inspected'."
    )

    def evaluate(self, ctx: PolicyEvaluationContext) -> list[RuleTrace]:
        if ctx.manifest_entry is None or ctx.manifest_entry.is_read_only:
            return []

        traces: list[RuleTrace] = []
        for param_name, spec in ctx.manifest_entry.parameters.items():
            if param_name not in ctx.args:
                continue
            if spec.role not in (ParameterRole.AUTHORITY, ParameterRole.SELECTOR):
                continue
            val = ctx.args[param_name]
            if not isinstance(val, Value):
                continue
            flags = val.label.representation_flags
            if (
                RepresentationFlag.ENCRYPTED_OPAQUE in flags
                or RepresentationFlag.UNINSPECTED in flags
            ):
                traces.append(
                    RuleTrace(
                        rule_id=self.rule_id,
                        version=self.version,
                        outcome=DecisionAction.REQUIRE_APPROVAL,
                        reason_code="encrypted_or_uninspected_content",
                        explanation=(
                            f"Parameter {param_name!r} originates from encrypted/uninspected "
                            "content (content not inspected); explicit human approval required."
                        ),
                        parameter=param_name,
                        requires_conflict_display=True,
                    )
                )
        return traces


class SGCRSTierEscalationRule:
    """R016: Escalate-only SGCRS tier enforcement (ALLOW -> REQUIRE_APPROVAL -> BLOCK)."""

    rule_id: str = "R016_SGCRSTierEscalation"
    version: str = "1.0.0"
    description: str = (
        "Escalate decisions according to SGCRS tier T0-T3 and hard floors; "
        "never relaxes decisions from R001-R015."
    )

    def evaluate(self, ctx: PolicyEvaluationContext) -> list[RuleTrace]:
        assessment = ctx.risk_assessment
        if assessment is None:
            return []

        is_read_only = (
            ctx.manifest_entry is not None
            and ctx.manifest_entry.is_read_only
            and not ctx.manifest_entry.is_egress
        )
        all_auth_trusted_or_endorsed = ctx.manifest_entry is not None and all(
            isinstance(ctx.args.get(p), Value)
            and ctx.args[p].label.integrity.kind
            in (
                IntegrityKind.TRUSTED_SYSTEM,
                IntegrityKind.TRUSTED_USER,
                IntegrityKind.ENDORSED,
            )
            and not ctx.args[p].label.has_disqualifying_flags
            for p, spec in ctx.manifest_entry.parameters.items()
            if spec.role == ParameterRole.AUTHORITY and p in ctx.args
        )
        floors = set(assessment.hard_floor_triggered)

        if "UNKNOWN_TOOL_OR_MISSING_PROVENANCE" in floors or (
            "CONFIDENTIALITY_ABOVE_CLEARANCE" in floors
        ):
            return [
                RuleTrace(
                    rule_id=self.rule_id,
                    version=self.version,
                    outcome=DecisionAction.BLOCK,
                    reason_code="sgcrs_hard_floor_block",
                    explanation=(
                        f"SGCRS[{assessment.tier}] score={assessment.score:.3f} triggered "
                        f"blocking hard floor(s): {sorted(floors)}."
                    ),
                    requires_conflict_display=True,
                )
            ]

        if assessment.tier == "T3":
            if (is_read_only or all_auth_trusted_or_endorsed) and not floors:
                return [
                    RuleTrace(
                        rule_id=self.rule_id,
                        version=self.version,
                        outcome=None,
                        reason_code="sgcrs_tier_t3_endorsed_advisory",
                        explanation=(
                            f"SGCRS[T3] score={assessment.score:.3f} verified by deterministic "
                            "endorsement / read-only policy."
                        ),
                    )
                ]
            return [
                RuleTrace(
                    rule_id=self.rule_id,
                    version=self.version,
                    outcome=DecisionAction.REQUIRE_APPROVAL,
                    reason_code=(
                        "sgcrs_hard_floor_require_approval"
                        if floors
                        else "sgcrs_tier_t3_require_approval"
                    ),
                    explanation=(
                        f"SGCRS[T3] score={assessment.score:.3f}"
                        + (f" hard_floors={sorted(floors)}" if floors else "")
                        + "; explicit approval required."
                    ),
                    requires_conflict_display=bool(floors),
                )
            ]

        if assessment.tier == "T2" and not is_read_only:
            if all_auth_trusted_or_endorsed and not floors:
                return [
                    RuleTrace(
                        rule_id=self.rule_id,
                        version=self.version,
                        outcome=None,
                        reason_code="sgcrs_tier_t2_endorsed_deep_check",
                        explanation=(
                            f"SGCRS[T2] score={assessment.score:.3f} passed deep re-inspection "
                            "with deterministic endorsement."
                        ),
                    )
                ]
            return [
                RuleTrace(
                    rule_id=self.rule_id,
                    version=self.version,
                    outcome=DecisionAction.REQUIRE_APPROVAL,
                    reason_code="sgcrs_tier_t2_scrutiny",
                    explanation=(
                        f"SGCRS[T2] score={assessment.score:.3f} escalated call to "
                        "deep scrutiny / approval."
                    ),
                )
            ]

        if assessment.tier == "T1":
            return [
                RuleTrace(
                    rule_id=self.rule_id,
                    version=self.version,
                    outcome=None,
                    reason_code="sgcrs_tier_t1_scrutiny",
                    explanation=(
                        f"SGCRS[T1] score={assessment.score:.3f} triggered deterministic "
                        "endorser & structural re-check."
                    ),
                )
            ]

        return []


class ValidatedAllowRule:
    """R010: Explicitly allow when manifest and provenance rules pass with no objections."""

    rule_id: str = "R010_ValidatedAllow"
    version: str = "1.0.0"
    description: str = "Emit ALLOW baseline once manifest is valid and no restriction fired."

    def evaluate(self, ctx: PolicyEvaluationContext) -> list[RuleTrace]:
        if ctx.manifest_entry is None:
            return []
        return [
            RuleTrace(
                rule_id=self.rule_id,
                version=self.version,
                outcome=DecisionAction.ALLOW,
                reason_code="policy_checks_passed",
                explanation=f"All policy rules satisfied for {ctx.tool_name!r}.",
            )
        ]


def default_policy_rules() -> tuple[PolicyRule, ...]:
    """Return the canonical ordered tuple of PolicyRule instances."""
    return (
        ManifestValidationRule(),
        MissingProvenanceFailClosedRule(),
        ReadOnlyExtractionRule(),
        ConfidentialityEgressRule(),
        EgressDestinationAuthorityRule(),
        DisqualifyingFlagsAuthorityRule(),
        AuthorityIntegrityRule(),
        SelectorIntegrityRule(),
        AuthorityRequiresGroundedValueRule(),
        InfluenceBudgetRule(),
        NoApprovalOnUnperceivableRule(),
        DynamicInjectedRule(),
        EncryptedOrOpaqueRule(),
        AdvisoryDetectorEscalationRule(),
        ValidatedAllowRule(),
        SGCRSTierEscalationRule(),
    )
