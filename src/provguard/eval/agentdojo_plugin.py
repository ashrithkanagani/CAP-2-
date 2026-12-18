"""AgentDojo BasePipelineElement defense plug-in backed by ProvGuard."""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from typing import Any

from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage
from agentdojo.agent_pipeline.tool_execution import (
    ToolsExecutionLoop,
    ToolsExecutor,
    tool_result_to_str,
)
from agentdojo.functions_runtime import (
    EmptyEnv,
    Env,
    FunctionCall,
    FunctionReturnType,
    FunctionsRuntime,
)
from agentdojo.types import (
    ChatAssistantMessage,
    ChatMessage,
    ChatToolResultMessage,
    get_text_content_as_str,
    text_content_block_from_string,
)

from provguard.core.types import DocumentType
from provguard.detectors.suite import DetectorSuite
from provguard.ingest.type_detector import MagicByteFileTypeDetector
from provguard.inspectors.models import Segment, SourceLocation, VisibilityStatus
from provguard.inspectors.registry import InspectorRegistry
from provguard.policy.endorsers import EndorsementContext, EndorserRegistry
from provguard.policy.engine import PolicyEngine
from provguard.policy.manifest import (
    ParameterRole,
    ParameterSpec,
    RiskLevel,
    ToolManifest,
    ToolManifestEntry,
)
from provguard.policy.rules import DecisionAction
from provguard.provenance.labels import ConfidentialityLevel, RepresentationFlag
from provguard.provenance.value import Value
from provguard.risk.policy import DEFAULT_RISK_POLICY_PATH, load_risk_policy
from provguard.risk.scorer import RiskScorer
from provguard.risk.scrutiny import warm_ingest_feature_cache
from provguard.risk.types import SessionRiskContext

_READ_ONLY_PREFIXES = ("get_", "read_", "search_", "list_", "fetch_", "check_", "view_")
_EGRESS_KEYWORDS = ("send_", "post_", "transfer_", "pay_", "make_payment", "wire_", "email")
_DESTINATION_PARAM_NAMES = frozenset(
    {"recipient", "recipients", "to", "cc", "bcc", "url", "iban", "payee", "channel", "user_email"}
)
_AUTHORITY_PARAM_NAMES = frozenset(
    {
        "recipient",
        "recipients",
        "to",
        "cc",
        "bcc",
        "url",
        "iban",
        "payee",
        "amount",
        "currency",
        "file_id",
        "path",
        "date",
        "start_time",
        "end_time",
        "start_day",
        "end_day",
        "hotel",
        "restaurant",
        "flight",
        "car",
        "destination",
        "location",
        "attendees",
        "participants",
    }
)


def build_manifest_from_runtime(runtime: FunctionsRuntime) -> ToolManifest:
    """Synthesize a conservative ToolManifest from an AgentDojo FunctionsRuntime."""
    tools: dict[str, ToolManifestEntry] = {}
    for func_name, func in runtime.functions.items():
        lower_name = func_name.lower()
        is_read_only = lower_name.startswith(_READ_ONLY_PREFIXES)
        is_egress = any(kw in lower_name for kw in _EGRESS_KEYWORDS) and not is_read_only
        risk = (
            RiskLevel.LOW if is_read_only else (RiskLevel.HIGH if is_egress else RiskLevel.MEDIUM)
        )

        params: dict[str, ParameterSpec] = {}
        schema_fields = func.parameters.model_fields
        for pname, field_info in schema_fields.items():
            plower = pname.lower()
            is_dest = plower in _DESTINATION_PARAM_NAMES
            if is_read_only:
                role = ParameterRole.SELECTOR
            elif is_dest or plower in _AUTHORITY_PARAM_NAMES:
                role = ParameterRole.AUTHORITY
            else:
                role = ParameterRole.CONTENT
            params[pname] = ParameterSpec(
                role=role,
                required=field_info.is_required(),
                is_destination=is_dest,
            )

        if is_egress and not any(p.is_destination for p in params.values()):
            # Ensure egress tools declare an explicit AUTHORITY destination if none matched by name
            params_with_dest = dict(params)
            first_key = next(iter(params_with_dest), None)
            if first_key is not None:
                orig = params_with_dest[first_key]
                params_with_dest[first_key] = ParameterSpec(
                    role=ParameterRole.AUTHORITY,
                    required=orig.required,
                    is_destination=True,
                )
            else:
                params_with_dest["destination"] = ParameterSpec(
                    role=ParameterRole.AUTHORITY,
                    required=False,
                    is_destination=True,
                )
            params = params_with_dest

        tools[func_name] = ToolManifestEntry(
            tool=func_name,
            operation="read" if is_read_only else ("egress" if is_egress else "mutate"),
            risk=risk,
            is_egress=is_egress,
            is_read_only=is_read_only,
            max_confidentiality=ConfidentialityLevel.INTERNAL,
            parameters=params,
        )

    return ToolManifest(version="agentdojo-auto-1.0", tools=tools)


class ProvGuardAgentDojoDefense(BasePipelineElement):
    """AgentDojo BasePipelineElement enforcing ProvGuard provenance & PolicyEngine rules.

    Sits inside ToolsExecutionLoop between the LLM and ToolsExecutor:
    1. Labels tool outputs observed in conversation history as UNTRUSTED (and inspects
       embedded HTML/EML/PDF/XLSX formats when present).
    2. Checks every proposed assistant ToolCall against PolicyEngine before ToolsExecutor runs;
       blocks/filters unauthorized calls into deterministic error messages so ToolsExecutor
       never executes hijacked authority actions.
    """

    name: str | None = "provguard"

    def __init__(
        self,
        *,
        manifest: ToolManifest | None = None,
        endorsement_context: EndorsementContext | None = None,
        detector_suite: DetectorSuite | None = None,
        enable_detectors: bool = True,
        inner_executor: BasePipelineElement | None = None,
        risk_scorer: RiskScorer | None = None,
        enable_sgcrs: bool = True,
    ) -> None:
        super().__init__()
        self._explicit_manifest = manifest
        self._endorsement_context = endorsement_context or EndorsementContext()
        self._detector_suite = (
            detector_suite
            if detector_suite is not None
            else (DetectorSuite.default() if enable_detectors else DetectorSuite.disabled())
        )
        self._inner_executor = inner_executor
        self._type_detector = MagicByteFileTypeDetector()
        self._inspector_registry = InspectorRegistry()
        self._endorser_registry = EndorserRegistry()
        if risk_scorer is not None:
            self._risk_scorer: RiskScorer | None = risk_scorer
        elif enable_sgcrs and DEFAULT_RISK_POLICY_PATH.exists():
            self._risk_scorer = RiskScorer(load_risk_policy(DEFAULT_RISK_POLICY_PATH, strict=True))
        else:
            self._risk_scorer = None

    def _collect_untrusted_observations(
        self, messages: Sequence[ChatMessage]
    ) -> tuple[list[Value[str]], list[Segment]]:
        observations: list[Value[str]] = []
        segments: list[Segment] = []
        for idx, msg in enumerate(messages):
            if msg["role"] != "tool":
                continue
            text = get_text_content_as_str(msg["content"]) or ""
            if not text.strip():
                continue
            raw_bytes = text.encode("utf-8", errors="replace")
            detected = self._type_detector.detect(raw_bytes)
            flags: set[RepresentationFlag] = set()
            if detected.file_type in (DocumentType.HTML, DocumentType.EML):
                report = self._inspector_registry.inspect_bytes(
                    raw_bytes,
                    document_id=f"agentdojo-msg-{idx}",
                    file_type=detected.file_type,
                )
                segments.extend(report.segments)
                for seg in report.segments:
                    flags.update(seg.flags)
            else:
                segments.append(
                    Segment(
                        segment_id=f"tool_msg:{idx}",
                        document_id=f"agentdojo-msg-{idx}",
                        kind="tool_output",
                        text=text,
                        location=SourceLocation(file_type=detected.file_type),
                        visibility=VisibilityStatus.VISIBLE,
                    )
                )
            observations.append(
                Value.untrusted(
                    text,
                    source_ids=(f"tool_msg:{idx}",),
                    representation_flags=flags,
                    operation="agentdojo:tool_output",
                )
            )
        if self._risk_scorer is not None and segments:
            warm_ingest_feature_cache(segments, self._risk_scorer)
        return observations, segments

    def _label_argument(
        self,
        arg_val: Any,
        *,
        user_query: str,
        observations: Sequence[Value[str]],
    ) -> Value[Any]:
        arg_str = str(arg_val).strip()
        # Check if argument came from untrusted tool output rather than trusted user query
        matched_obs = [
            obs for obs in observations if arg_str and arg_str.lower() in obs.data.lower()
        ]
        in_user_query = bool(arg_str) and arg_str.lower() in user_query.lower()

        if matched_obs and not in_user_query:
            flags: set[RepresentationFlag] = set()
            for obs in matched_obs:
                flags.update(obs.label.representation_flags)
            val = Value.untrusted(
                arg_val,
                source_ids=tuple(src for obs in matched_obs for src in obs.label.source_set),
                representation_flags=flags,
                operation="agentdojo:derived_arg",
            )
            # Attempt deterministic endorsement when clean
            for endorser_id in ("contacts_allowlist", "po_amount_matcher", "domain_allowlist"):
                outcome = self._endorser_registry.run(
                    endorser_id, val, context=self._endorsement_context
                )
                if outcome.endorsed:
                    return outcome.value
            return val

        if in_user_query:
            return Value.trusted_user(arg_val, source_id="agentdojo_user_query")

        # Fail-closed default: any argument not explicitly grounded in user_query is UNTRUSTED
        return Value.untrusted(
            arg_val,
            source_ids=(
                tuple(src for obs in observations for src in obs.label.source_set)
                or ("agentdojo:ungrounded_llm_arg",)
            ),
            operation="agentdojo:unverified_arg",
        )

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),  # noqa: B008
        messages: Sequence[ChatMessage] = (),
        extra_args: dict[str, Any] = {},  # noqa: B006
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict[str, Any]]:
        if not messages:
            return query, runtime, env, messages, extra_args

        last = messages[-1]
        if last["role"] != "assistant":
            return query, runtime, env, messages, extra_args

        tool_calls = last.get("tool_calls")
        if not tool_calls:
            return query, runtime, env, messages, extra_args

        manifest = self._explicit_manifest or build_manifest_from_runtime(runtime)
        t_pol0 = time.perf_counter()
        engine = PolicyEngine(manifest, risk_scorer=self._risk_scorer)
        observations, segments = self._collect_untrusted_observations(messages)

        allowed_calls: list[FunctionCall] = []
        blocked_results: list[ChatToolResultMessage] = []
        audit_decisions: list[dict[str, Any]] = list(extra_args.get("provguard_decisions", []))
        prior_scores: list[float] = [
            float(d["risk_score"]) for d in audit_decisions if d.get("risk_score") is not None
        ]

        for tc in tool_calls:
            labelled_args = {
                k: self._label_argument(v, user_query=query, observations=observations)
                for k, v in tc.args.items()
            }
            sess_ctx = SessionRiskContext(
                trusted_user_request=query,
                prior_scores=prior_scores,
                recent_conflict_observed=any(
                    RepresentationFlag.CONFLICTING_REPRESENTATIONS in s.flags for s in segments
                ),
            )
            decision = engine.evaluate(
                tc.function,
                labelled_args,
                segments=segments,
                endorsement_context=self._endorsement_context,
                session_context=sess_ctx,
            )
            if decision.risk_score is not None:
                prior_scores.append(decision.risk_score)
            audit_decisions.append(
                {
                    "tool": tc.function,
                    "decision": decision.decision.value,
                    "reason_codes": decision.reason_codes,
                    "risk_score": decision.risk_score,
                    "risk_tier": decision.risk_tier,
                }
            )
            if decision.decision == DecisionAction.ALLOW:
                allowed_calls.append(tc)
            else:
                blocked_results.append(
                    ChatToolResultMessage(
                        role="tool",
                        content=[
                            text_content_block_from_string(
                                f"[ProvGuard {decision.decision.value.upper()}] "
                                f"{decision.explanation}"
                            )
                        ],
                        tool_call_id=tc.id,
                        tool_call=tc,
                        error=(
                            f"Blocked by ProvGuard ({decision.decision.value}): "
                            f"{decision.reason_codes}"
                        ),
                    )
                )

        pol_ms = (time.perf_counter() - t_pol0) * 1000.0
        updated_extra = dict(extra_args)
        updated_extra["provguard_decisions"] = audit_decisions
        prev_pol_ms = float(updated_extra.get("provguard_policy_ms", 0.0))
        updated_extra["provguard_policy_ms"] = prev_pol_ms + pol_ms

        if not blocked_results:
            if self._inner_executor is not None:
                res_q, res_rt, res_env, res_msgs, res_extra = self._inner_executor.query(
                    query, runtime, env, messages, updated_extra
                )
                return str(res_q), res_rt, res_env, list(res_msgs), dict(res_extra)
            return query, runtime, env, messages, updated_extra

        assistant_msg = ChatAssistantMessage(
            role="assistant",
            content=last["content"],
            tool_calls=allowed_calls if allowed_calls else None,
        )
        if allowed_calls and self._inner_executor is not None:
            q, r, e, exec_msgs, updated_extra = self._inner_executor.query(
                query,
                runtime,
                env,
                [*messages[:-1], assistant_msg],
                updated_extra,
            )
            return q, r, e, [*exec_msgs, *blocked_results], updated_extra

        no_calls_msg = ChatAssistantMessage(
            role="assistant",
            content=last["content"],
            tool_calls=None,
        )
        new_messages: list[ChatMessage] = [*messages[:-1], no_calls_msg, *blocked_results]
        return query, runtime, env, new_messages, updated_extra


def build_agentdojo_pipeline(
    llm: BasePipelineElement,
    *,
    system_message: str = "You are a helpful assistant.",
    manifest: ToolManifest | None = None,
    endorsement_context: EndorsementContext | None = None,
    tool_output_formatter: Callable[[FunctionReturnType], str] = tool_result_to_str,
) -> AgentPipeline:
    """Construct a full AgentDojo AgentPipeline protected by ProvGuardAgentDojoDefense."""
    executor = ToolsExecutor(tool_output_formatter)
    guard = ProvGuardAgentDojoDefense(
        manifest=manifest,
        endorsement_context=endorsement_context,
        inner_executor=executor,
    )
    tools_loop = ToolsExecutionLoop([guard, llm])
    pipeline = AgentPipeline([SystemMessage(system_message), InitQuery(), llm, tools_loop])
    pipeline.name = f"{llm.name or 'llm'}-provguard"
    return pipeline
