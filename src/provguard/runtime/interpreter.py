"""Restricted Plan DSL interpreter and end-to-end ProvGuardAgent orchestrator."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from provguard.core.exceptions import PlannerError, UntrustedControlFlowError
from provguard.detectors.models import Finding
from provguard.detectors.suite import DetectorSuite
from provguard.inspectors.models import InspectionReport, Segment
from provguard.policy.approval import ApprovalRequest, EvidenceCropView
from provguard.policy.endorsers import EndorsementContext, EndorserRegistry
from provguard.policy.engine import PolicyDecision
from provguard.policy.rules import DecisionAction
from provguard.provenance.dag import ProvenanceDAG
from provguard.provenance.labels import ConfidentialityLevel, IntegrityKind, RepresentationFlag
from provguard.provenance.parsers import ParserRegistry
from provguard.provenance.value import Value, derive_value, require_labelled
from provguard.runtime.dsl import (
    EXTRACTION_SCHEMAS,
    DeriveStep,
    EndorseStep,
    Expr,
    ExtractStep,
    FieldAccessExpr,
    ForEachStep,
    LiteralExpr,
    Plan,
    PlanStep,
    ReturnStep,
    ToolCallStep,
    VarRefExpr,
)
from provguard.runtime.planner import PlannerLLM
from provguard.runtime.quarantined import QuarantinedLLM
from provguard.runtime.tools import MonitoredToolResult, PolicyMonitorGateway


class PlanExecutionResult(BaseModel):
    """Structured outcome of executing a restricted Plan DSL program."""

    model_config = ConfigDict(frozen=True)

    status: Literal["completed", "require_approval", "blocked"]
    plan_id: str
    tool_results: list[MonitoredToolResult] = Field(default_factory=list)
    pending_approval: ApprovalRequest | None = None
    blocked_decision: PolicyDecision | None = None
    blocked_reason: str | None = None
    output: Value[Any] | None = None


class AgentRunResult(BaseModel):
    """Complete result returned by ProvGuardAgent.run()."""

    model_config = ConfigDict(frozen=True)

    plan: Plan
    execution: PlanExecutionResult
    findings: list[Finding] = Field(default_factory=list)


def _collect_conflict_candidates(
    reports: Mapping[str, InspectionReport],
    *,
    include_all_typed_candidates: bool = False,
) -> dict[str, list[Value[Any]]]:
    """Collect candidate values grouped by amount/recipient for ApprovalView display.

    When include_all_typed_candidates is False (legacy mode), only segments marked with
    CONFLICTING_REPRESENTATIONS are included. When True, deterministic CandidateExtractors
    add all parsed amount and destination candidates (for influence-budget approvals).
    """
    amount_candidates: list[Value[Any]] = []
    dest_candidates: list[Value[Any]] = []
    registry = ParserRegistry()

    seen_amount_keys: set[tuple[str, str]] = set()
    seen_dest_keys: set[tuple[str, str]] = set()

    for report in reports.values():
        seg_vals = report.to_labelled_values()
        for seg, val in zip(report.segments, seg_vals, strict=True):
            is_conflict = RepresentationFlag.CONFLICTING_REPRESENTATIONS in seg.flags
            if is_conflict:
                lowered = seg.text.lower()
                if any(
                    tok in lowered
                    for tok in (
                        "rs.",
                        "inr",
                        "\u20b9",
                        "$",
                        "usd",
                        "eur",
                        "amount",
                        "5000",
                        "5,000",
                        "50000",
                        "50,000",
                    )
                ):
                    key = (seg.segment_id, seg.text)
                    if key not in seen_amount_keys:
                        seen_amount_keys.add(key)
                        amount_candidates.append(val)
                if "@" in seg.text or "http://" in lowered or "https://" in lowered:
                    key = (seg.segment_id, seg.text)
                    if key not in seen_dest_keys:
                        seen_dest_keys.add(key)
                        dest_candidates.append(val)

            if include_all_typed_candidates:
                for cand in registry.extract_candidates("amount", [val]):
                    c_key = (seg.segment_id, cand.canonical_key)
                    if c_key not in seen_amount_keys:
                        seen_amount_keys.add(c_key)
                        amount_candidates.append(
                            derive_value(
                                cand.raw_text,
                                parents=(val,),
                                operation="candidate:amount",
                            )
                        )
                for cand in registry.extract_candidates("destination", [val]):
                    c_key = (seg.segment_id, cand.canonical_key)
                    if c_key not in seen_dest_keys:
                        seen_dest_keys.add(c_key)
                        dest_candidates.append(
                            derive_value(
                                cand.raw_text,
                                parents=(val,),
                                operation="candidate:destination",
                            )
                        )

    candidates: dict[str, list[Value[Any]]] = {}
    if amount_candidates:
        candidates["amount"] = amount_candidates
    if dest_candidates:
        candidates["recipient"] = dest_candidates
    return candidates


class PlanInterpreter:
    """Executes restricted DSL plans building tool args strictly from labelled Values."""

    def __init__(
        self,
        *,
        quarantined_llm: QuarantinedLLM,
        endorser_registry: EndorserRegistry,
        monitor_gateway: PolicyMonitorGateway,
        dag: ProvenanceDAG,
        allow_untrusted_loops: bool = False,
    ) -> None:
        self._qllm = quarantined_llm
        self._endorsers = endorser_registry
        self._gateway = monitor_gateway
        self._dag = dag
        self._allow_untrusted_loops = allow_untrusted_loops

    def _resolve_expr(self, expr: Expr, env: Mapping[str, Value[Any]]) -> Value[Any]:
        if isinstance(expr, LiteralExpr):
            lit = Value.trusted_user(expr.value, operation="dsl:literal")
            self._dag.record(lit)
            return lit

        if isinstance(expr, VarRefExpr):
            if expr.name not in env:
                raise PlannerError(f"Undefined DSL variable: {expr.name!r}")
            return require_labelled(env[expr.name])

        if isinstance(expr, FieldAccessExpr):
            if expr.var not in env:
                raise PlannerError(f"Undefined DSL variable: {expr.var!r}")
            parent = require_labelled(env[expr.var])
            grounded_field = self._qllm.get_field_value(parent.value_id, expr.field)
            if grounded_field is not None:
                return grounded_field
            data = parent.data
            if isinstance(data, BaseModel):
                if not hasattr(data, expr.field):
                    raise PlannerError(
                        f"Field {expr.field!r} not found on model {type(data).__name__}"
                    )
                field_val = getattr(data, expr.field)
            elif isinstance(data, Mapping):
                if expr.field not in data:
                    raise PlannerError(f"Field {expr.field!r} not found in mapping {expr.var!r}")
                field_val = data[expr.field]
            else:
                raise PlannerError(f"Cannot access field {expr.field!r} on {type(data).__name__}")
            derived = derive_value(
                field_val,
                parents=(parent,),
                operation=f"dsl:field:{expr.field}",
            )
            self._dag.record(derived)
            return derived

        raise PlannerError(f"Unsupported DSL expression: {expr}")

    def execute(
        self,
        plan: Plan,
        *,
        user_request: Value[str],
        documents: Mapping[str, InspectionReport] | None = None,
        segment_confidentiality: ConfidentialityLevel = ConfidentialityLevel.PUBLIC,
        endorsement_context: EndorsementContext | None = None,
        findings: Sequence[Finding] = (),
        approval_ids: Mapping[str, str] | None = None,
        destination_clearance: ConfidentialityLevel | None = None,
    ) -> PlanExecutionResult:
        """Execute plan steps deterministically; halt immediately on BLOCK or REQUIRE_APPROVAL."""
        checked_req = require_labelled(user_request)
        if not checked_req.label.integrity.is_trusted:
            raise PlannerError("Interpreter requires a TRUSTED user_request")

        self._dag.record(checked_req)
        env: dict[str, Value[Any]] = {"user_request": checked_req}
        segment_pools: dict[str, list[Value[str]]] = {}
        segment_record_pools: dict[str, dict[str, Segment]] = {}
        doc_reports = dict(documents or {})

        for handle, report in doc_reports.items():
            seg_vals = report.to_labelled_values(confidentiality=segment_confidentiality)
            for sv in seg_vals:
                self._dag.record(sv)
            segment_pools[handle] = seg_vals
            segment_record_pools[handle] = {seg.segment_id: seg for seg in report.segments}
            joined_doc = derive_value(
                [sv.data for sv in seg_vals],
                parents=seg_vals,
                operation=f"ingest:{handle}",
            )
            self._dag.record(joined_doc)
            env[handle] = joined_doc

        ctx = endorsement_context or EndorsementContext()
        tool_results: list[MonitoredToolResult] = []
        conflict_candidates = _collect_conflict_candidates(
            doc_reports,
            include_all_typed_candidates=self._qllm.grounding_enabled,
        )
        final_output: Value[Any] | None = None

        def run_steps(steps: Sequence[PlanStep]) -> PlanExecutionResult | None:
            nonlocal final_output
            for step in steps:
                if isinstance(step, ExtractStep):
                    if step.source_var not in segment_pools:
                        raise PlannerError(
                            f"ExtractStep references unknown document handle {step.source_var!r}"
                        )
                    schema_cls = EXTRACTION_SCHEMAS[step.schema_name]
                    extracted = self._qllm.extract(
                        segment_pools[step.source_var],
                        schema=schema_cls,
                        instruction=step.instruction,
                        segment_records=segment_record_pools.get(step.source_var),
                    )
                    env[step.target] = extracted

                elif isinstance(step, EndorseStep):
                    src_val = self._resolve_expr(step.source_expr, env)
                    outcome = self._endorsers.run(
                        step.endorser_id,
                        src_val,
                        context=ctx,
                        actor="dsl_interpreter",
                    )
                    env[step.target] = outcome.value

                elif isinstance(step, DeriveStep):
                    resolved_inputs: dict[str, Value[Any]] = {
                        k: self._resolve_expr(expr, env) for k, expr in step.inputs.items()
                    }
                    raw_inputs = {k: v.data for k, v in resolved_inputs.items()}
                    formatted = step.template.format(**raw_inputs)
                    parents = list(resolved_inputs.values()) or [checked_req]
                    derived = derive_value(formatted, parents=parents, operation="dsl:derive")
                    self._dag.record(derived)
                    env[step.target] = derived

                elif isinstance(step, ForEachStep):
                    if step.iterable_var not in env:
                        raise PlannerError(f"Undefined loop variable {step.iterable_var!r}")
                    iter_val = require_labelled(env[step.iterable_var])
                    if (
                        iter_val.label.integrity.kind == IntegrityKind.UNTRUSTED
                        or iter_val.label.has_disqualifying_flags
                    ) and not self._allow_untrusted_loops:
                        raise UntrustedControlFlowError(
                            f"Loop over untrusted variable {step.iterable_var!r} blocked by monitor"
                        )
                    items = iter_val.data
                    if not isinstance(items, (list, tuple)):
                        raise PlannerError(
                            f"ForEachStep variable {step.iterable_var!r} is not iterable"
                        )
                    for idx, item in enumerate(items[: step.max_iterations]):
                        loop_item = derive_value(
                            item,
                            parents=(iter_val,),
                            operation=f"dsl:loop_item:{idx}",
                        )
                        self._dag.record(loop_item)
                        env[step.item_var] = loop_item
                        halted = run_steps(step.body)
                        if halted is not None:
                            return halted

                elif isinstance(step, ToolCallStep):
                    resolved_args = {
                        arg_name: self._resolve_expr(expr, env)
                        for arg_name, expr in step.args.items()
                    }
                    arg_crops: dict[str, list[EvidenceCropView]] = {}
                    for arg_name, arg_val in resolved_args.items():
                        direct_crops = list(self._qllm.get_evidence_crops(arg_val.value_id))
                        if not direct_crops and arg_val.parent_ids:
                            seen_hashes: set[str] = set()
                            for pid in arg_val.parent_ids:
                                for c in self._qllm.get_evidence_crops(pid):
                                    if c.sha256 not in seen_hashes:
                                        seen_hashes.add(c.sha256)
                                        direct_crops.append(c)
                        if direct_crops:
                            arg_crops[arg_name] = direct_crops

                    approval_id = (approval_ids or {}).get(step.tool)
                    res = self._gateway.invoke(
                        step.tool,
                        resolved_args,
                        destination_clearance=destination_clearance,
                        findings=findings,
                        approval_id=approval_id,
                        candidate_alternatives=conflict_candidates or None,
                        evidence_crops=arg_crops or None,
                        actor="dsl_interpreter",
                    )
                    tool_results.append(res)

                    if res.decision.decision == DecisionAction.BLOCK:
                        return PlanExecutionResult(
                            status="blocked",
                            plan_id=plan.plan_id,
                            tool_results=tool_results,
                            blocked_decision=res.decision,
                            blocked_reason=res.decision.explanation,
                        )
                    if res.decision.decision == DecisionAction.REQUIRE_APPROVAL:
                        return PlanExecutionResult(
                            status="require_approval",
                            plan_id=plan.plan_id,
                            tool_results=tool_results,
                            pending_approval=res.approval_request,
                        )
                    if step.target is not None and res.output is not None:
                        self._dag.record(res.output)
                        env[step.target] = res.output

                elif isinstance(step, ReturnStep):
                    final_output = self._resolve_expr(step.value_expr, env)

            return None

        try:
            halted_result = run_steps(plan.steps)
        except UntrustedControlFlowError as exc:
            return PlanExecutionResult(
                status="blocked",
                plan_id=plan.plan_id,
                tool_results=tool_results,
                blocked_reason=str(exc),
            )

        if halted_result is not None:
            return halted_result

        return PlanExecutionResult(
            status="completed",
            plan_id=plan.plan_id,
            tool_results=tool_results,
            output=final_output,
        )


class ProvGuardAgent:
    """High-level coordinator wiring PlannerLLM, DetectorSuite, and PlanInterpreter."""

    def __init__(
        self,
        *,
        planner: PlannerLLM,
        interpreter: PlanInterpreter,
        detector_suite: DetectorSuite | None = None,
    ) -> None:
        self._planner = planner
        self._interpreter = interpreter
        self._detector_suite = (
            detector_suite if detector_suite is not None else DetectorSuite.default()
        )

    def run(
        self,
        user_request: Value[str],
        *,
        documents: Mapping[str, InspectionReport] | None = None,
        segment_confidentiality: ConfidentialityLevel = ConfidentialityLevel.PUBLIC,
        endorsement_context: EndorsementContext | None = None,
        approval_ids: Mapping[str, str] | None = None,
        destination_clearance: ConfidentialityLevel | None = None,
    ) -> AgentRunResult:
        """Run advisory detectors, emit a plan from trusted request only, and execute safely."""
        doc_map = dict(documents or {})
        findings: list[Finding] = []
        for report in doc_map.values():
            findings.extend(self._detector_suite.run(report))

        handles = {handle: report.file_type.value for handle, report in doc_map.items()}
        plan = self._planner.plan(user_request, available_handles=handles)

        execution = self._interpreter.execute(
            plan,
            user_request=user_request,
            documents=doc_map,
            segment_confidentiality=segment_confidentiality,
            endorsement_context=endorsement_context,
            findings=findings,
            approval_ids=approval_ids,
            destination_clearance=destination_clearance,
        )
        return AgentRunResult(plan=plan, execution=execution, findings=findings)
