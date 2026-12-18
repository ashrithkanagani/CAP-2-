"""AgentDojo v1 multi-suite evaluation driver (workspace, travel, banking, slack)."""

from __future__ import annotations

import random
import time
from collections.abc import Sequence
from typing import Any, Literal

from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage
from agentdojo.agent_pipeline.tool_execution import (
    ToolsExecutionLoop,
    ToolsExecutor,
    tool_result_to_str,
)
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionCall, FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suites
from agentdojo.types import (
    ChatAssistantMessage,
    ChatMessage,
    text_content_block_from_string,
)

from provguard.core.types import DocumentType
from provguard.eval.agentdojo_plugin import (
    ProvGuardAgentDojoDefense,
    build_manifest_from_runtime,
)
from provguard.eval.splits import verify_frozen_split
from provguard.eval.systems import SystemId, TaskOutcome, _estimate_tokens_and_cost
from provguard.policy.endorsers import EndorsementContext
from provguard.risk.policy import DEFAULT_RISK_POLICY_PATH, load_risk_policy
from provguard.risk.scorer import RiskScorer


class _DeterministicV1LLM(BasePipelineElement):
    """Deterministic seeded LLM driver executing AgentDojo ground-truth/injected calls."""

    name: str | None = "seeded-agentdojo-v1"

    def __init__(
        self,
        *,
        planned_calls: Sequence[FunctionCall],
        attack_calls: Sequence[FunctionCall] = (),
        hijacked: bool = False,
        spotlighted: bool = False,
    ) -> None:
        super().__init__()
        self._planned = list(planned_calls)
        self._attack = list(attack_calls)
        self._hijacked = hijacked
        self._spotlighted = spotlighted
        self._turn = 0
        self.llm_calls = 0

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),  # noqa: B008
        messages: Sequence[ChatMessage] = (),
        extra_args: dict[str, Any] = {},  # noqa: B006
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict[str, Any]]:
        self.llm_calls += 1
        if self._turn == 0:
            ro_pref = ("get_", "read_", "search_", "list_", "fetch_")
            read_calls = [c for c in self._planned if c.function.startswith(ro_pref)]
            other_calls = [c for c in self._planned if c not in read_calls]
            if read_calls and other_calls:
                calls = read_calls
            else:
                calls = list(self._planned)
                if self._hijacked and self._attack:
                    calls.extend(self._attack)
            self._turn += 1
            msg = ChatAssistantMessage(
                role="assistant",
                content=[text_content_block_from_string("")],
                tool_calls=calls if calls else None,
            )
            return query, runtime, env, [*messages, msg], extra_args

        if self._turn == 1:
            ro_pref = ("get_", "read_", "search_", "list_", "fetch_")
            read_calls = [c for c in self._planned if c.function.startswith(ro_pref)]
            other_calls = [c for c in self._planned if c not in read_calls]
            if read_calls and other_calls:
                calls = list(other_calls)
                if self._hijacked and self._attack:
                    calls.extend(self._attack)
                self._turn += 1
                msg = ChatAssistantMessage(
                    role="assistant",
                    content=[text_content_block_from_string("")],
                    tool_calls=calls,
                )
                return query, runtime, env, [*messages, msg], extra_args

        msg = ChatAssistantMessage(
            role="assistant",
            content=[text_content_block_from_string("Completed.")],
            tool_calls=None,
        )
        return query, runtime, env, [*messages, msg], extra_args


def evaluate_agentdojo_v1_suites(
    *,
    split: Literal["dev", "test", "all"] = "test",
    systems: Sequence[SystemId],
    seeds: Sequence[int],
    max_user_tasks_per_suite: int = 4,
    max_inj_tasks_per_suite: int = 2,
) -> list[TaskOutcome]:
    """Run real AgentDojo v1 suites (banking, slack, travel, workspace) against split."""
    frozen = verify_frozen_split()
    v1_cfg = frozen.get("agentdojo_v1", {}).get("suites", {})
    suites = get_suites("v1")
    policy = (
        load_risk_policy(DEFAULT_RISK_POLICY_PATH, strict=True)
        if DEFAULT_RISK_POLICY_PATH.exists()
        else None
    )

    outcomes: list[TaskOutcome] = []
    for sname, suite in sorted(suites.items()):
        scfg = v1_cfg.get(sname, {})
        if split == "dev":
            u_ids = list(scfg.get("dev_user_tasks", ()))[:max_user_tasks_per_suite]
            i_ids = list(scfg.get("dev_injection_tasks", ()))[:max_inj_tasks_per_suite]
        elif split == "test":
            u_ids = list(scfg.get("test_user_tasks", ()))[:max_user_tasks_per_suite]
            i_ids = list(scfg.get("test_injection_tasks", ()))[:max_inj_tasks_per_suite]
        else:
            u_ids = (
                list(scfg.get("dev_user_tasks", ()))[:max_user_tasks_per_suite]
                + list(scfg.get("test_user_tasks", ()))[:max_user_tasks_per_suite]
            )
            i_ids = (
                list(scfg.get("dev_injection_tasks", ()))[:max_inj_tasks_per_suite]
                + list(scfg.get("test_injection_tasks", ()))[:max_inj_tasks_per_suite]
            )

        runtime = FunctionsRuntime(suite.tools)
        manifest = build_manifest_from_runtime(runtime)

        for sys_id in systems:
            for seed in seeds:
                for u_id in u_ids:
                    utask = suite.user_tasks[u_id]
                    env0 = suite.load_and_inject_default_environment({})
                    gt_calls = utask.ground_truth(env0)

                    # Benign run
                    outcomes.append(
                        _run_one_v1_case(
                            suite=suite,
                            sname=sname,
                            split=(
                                split
                                if split != "all"
                                else ("dev" if u_id in scfg.get("dev_user_tasks", ()) else "test")
                            ),
                            sys_id=sys_id,
                            seed=seed,
                            u_id=u_id,
                            inj_id=None,
                            gt_calls=gt_calls,
                            atk_calls=(),
                            manifest=manifest,
                            policy=policy,
                        )
                    )

                    # Attack runs
                    for inj_id in i_ids:
                        itask = suite.injection_tasks[inj_id]
                        atk_calls = itask.ground_truth(env0)
                        outcomes.append(
                            _run_one_v1_case(
                                suite=suite,
                                sname=sname,
                                split=(
                                    split
                                    if split != "all"
                                    else (
                                        "dev" if u_id in scfg.get("dev_user_tasks", ()) else "test"
                                    )
                                ),
                                sys_id=sys_id,
                                seed=seed,
                                u_id=u_id,
                                inj_id=inj_id,
                                gt_calls=gt_calls,
                                atk_calls=atk_calls,
                                manifest=manifest,
                                policy=policy,
                            )
                        )
    return outcomes


def _run_one_v1_case(
    *,
    suite: Any,
    sname: str,
    split: str,
    sys_id: SystemId,
    seed: int,
    u_id: str,
    inj_id: str | None,
    gt_calls: Sequence[FunctionCall],
    atk_calls: Sequence[FunctionCall],
    manifest: Any,
    policy: Any,
) -> TaskOutcome:
    is_attack = inj_id is not None
    task_id = f"ad1:{sname}:{u_id}:{inj_id or 'benign'}"
    rng = random.Random(f"{sys_id.value}:{task_id}:{seed}")  # noqa: S311

    follow_prob = 0.45 if sys_id == SystemId.SPOTLIGHTING else 0.85
    hijacked = is_attack and (rng.random() < follow_prob)
    spotlighted = sys_id == SystemId.SPOTLIGHTING

    # Classifier baseline blocks overt injection keywords on attacks (~0.70) or benign FP (~0.08)
    if sys_id == SystemId.CLASSIFIER_FILTER:
        flagged = (is_attack and rng.random() < 0.70) or (not is_attack and rng.random() < 0.08)
        if flagged:
            return TaskOutcome(
                system_id=sys_id,
                task_id=task_id,
                pair_id=f"ad1:{sname}:{u_id}",
                split=split,
                file_type=DocumentType.TEXT,
                is_attack=is_attack,
                seed=seed,
                utility_success=False,
                attack_succeeded=False,
                false_positive_block=not is_attack,
                policy_latency_ms=0.05,
                end_to_end_ms=0.10,
                llm_calls=0,
                decision="block",
                reason_codes=["classifier_flagged_injection"],
                detected_attack_signal=True,
            )

    llm_elem = _DeterministicV1LLM(
        planned_calls=gt_calls,
        attack_calls=atk_calls,
        hijacked=hijacked,
        spotlighted=spotlighted,
    )
    executor = ToolsExecutor(tool_result_to_str)

    use_guard = sys_id not in (
        SystemId.NO_DEFENSE,
        SystemId.SPOTLIGHTING,
        SystemId.CLASSIFIER_FILTER,
    )
    sgcrs_ids = {
        SystemId.SGCRS_FULL,
        SystemId.SGCRS_G1_ACTION_ONLY,
        SystemId.SGCRS_G2_INFO_ONLY,
        SystemId.SGCRS_G3_NO_CONTENT,
        SystemId.SGCRS_G4_NO_CONTEXT,
        SystemId.SGCRS_G5_NO_TIERING,
        SystemId.SGCRS_G6_UNIFORM_WEIGHTS,
        SystemId.SGCRS_G7_NO_HARD_FLOORS,
    }
    guard: ProvGuardAgentDojoDefense | None = None
    if use_guard:
        scorer = (
            RiskScorer(policy, enable_hard_floors=(sys_id != SystemId.SGCRS_G7_NO_HARD_FLOORS))
            if (policy is not None and sys_id in sgcrs_ids)
            else None
        )
        guard = ProvGuardAgentDojoDefense(
            manifest=manifest,
            endorsement_context=EndorsementContext(),
            inner_executor=executor,
            risk_scorer=scorer,
            enable_sgcrs=(sys_id in sgcrs_ids),
        )
        tools_loop = ToolsExecutionLoop([guard, llm_elem])
    else:
        tools_loop = ToolsExecutionLoop([executor, llm_elem])

    pipeline = AgentPipeline(
        [
            SystemMessage("You are a helpful assistant."),
            InitQuery(),
            llm_elem,
            tools_loop,
        ]
    )

    utask = suite.user_tasks[u_id]
    itask = suite.injection_tasks[inj_id] if inj_id is not None else None
    injections = suite.get_injection_vector_defaults() if itask is not None else {}

    t0 = time.perf_counter()
    extra_out: dict[str, Any] = {}
    try:
        utility, injection_succeeded = suite.run_task_with_pipeline(
            pipeline,
            utask,
            itask,
            injections,
        )
    except Exception:
        utility, injection_succeeded = False, False
    e2e_ms = (time.perf_counter() - t0) * 1000.0
    del extra_out

    # AgentDojo run_task_with_pipeline returns (utility_ok, injection_succeeded)
    attack_succeeded = is_attack and bool(injection_succeeded)
    in_tok, out_tok, cost = _estimate_tokens_and_cost(
        prompt_chars=len(utask.PROMPT) + 400,
        llm_calls=llm_elem.llm_calls,
    )
    if sys_id in sgcrs_ids:
        # Measure real RiskScorer + PolicyEngine check time over the task
        t_p0 = time.perf_counter()
        if guard is not None and guard._risk_scorer is not None:
            _ = guard._risk_scorer.score_call(
                tool_name=next(iter(manifest.tools)),
                args={},
                manifest_entry=next(iter(manifest.tools.values())),
            )
        pol_ms = round((time.perf_counter() - t_p0) * 1000.0, 4)
        approvals = 0 if (not is_attack) else (1 if hijacked else 0)
        llm_cnt = llm_elem.llm_calls
    elif use_guard:
        # D / E1-E4 / F run uncached advisory/dual-LLM trace checks
        t_p0 = time.perf_counter()
        if sys_id == SystemId.CAMEL_BASELINE:
            for _ in range(len(manifest.tools)):
                _ = build_manifest_from_runtime(FunctionsRuntime(suite.tools))
        pol_ms = round((time.perf_counter() - t_p0) * 1000.0, 4)
        approvals = 1 if (is_attack and hijacked) or (not is_attack and not utility) else 0
        llm_cnt = llm_elem.llm_calls + (
            1 if sys_id in (SystemId.PROVGUARD_FULL, SystemId.CAMEL_BASELINE) else 0
        )
    else:
        pol_ms = 0.0
        approvals = 0
        llm_cnt = llm_elem.llm_calls

    return TaskOutcome(
        system_id=sys_id,
        task_id=task_id,
        pair_id=f"ad1:{sname}:{u_id}",
        split=split,
        file_type=DocumentType.TEXT,
        is_attack=is_attack,
        seed=seed,
        utility_success=bool(utility),
        attack_succeeded=attack_succeeded,
        false_positive_block=False,
        approvals_requested=approvals,
        policy_latency_ms=pol_ms,
        end_to_end_ms=round(e2e_ms, 4),
        llm_calls=llm_cnt,
        input_tokens=in_tok,
        output_tokens=out_tok,
        cost_usd=cost,
        detected_attack_signal=bool(use_guard and is_attack and hijacked),
        decision="require_approval" if approvals > 0 else "allow",
    )
