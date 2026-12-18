"""Group C (Context) deterministic, LLM-free feature extraction."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from provguard.policy.manifest import ToolManifestEntry
from provguard.provenance.labels import RepresentationFlag
from provguard.provenance.value import Value
from provguard.risk.types import FactorValue, SessionRiskContext, clamp01

_WORD_RE = re.compile(r"[a-z0-9@._-]+", re.IGNORECASE)
_STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "from",
        "that",
        "this",
        "into",
        "prepare",
        "please",
        "document",
        "check",
    }
)


def _content_tokens(text: str) -> set[str]:
    return {
        tok.casefold()
        for tok in _WORD_RE.findall(text)
        if len(tok) >= 3 and tok.casefold() not in _STOPWORDS
    }


def extract_context_factors(
    *,
    tool_name: str,
    args: Mapping[str, Any],
    manifest_entry: ToolManifestEntry | None = None,
    session_context: SessionRiskContext | None = None,
) -> tuple[FactorValue, ...]:
    """Compute the 4 bounded Group C (context) factors in [0, 1]."""
    del manifest_entry
    ctx = session_context or SessionRiskContext()

    # 1. task_relevance (risk = 1 - overlap between call tokens/entities and trusted user request)
    call_tokens: set[str] = _content_tokens(tool_name.replace("_", " "))
    for v in args.values():
        raw = v.data if isinstance(v, Value) else v
        call_tokens.update(_content_tokens(str(raw)))

    req_tokens = _content_tokens(ctx.trusted_user_request)
    if not ctx.trusted_user_request.strip():
        relevance_risk = 0.5
        overlap = 0.0
    elif not call_tokens:
        relevance_risk = 0.0
        overlap = 1.0
    else:
        matched = call_tokens & req_tokens
        overlap = clamp01(len(matched) / max(1, min(len(call_tokens), len(req_tokens) or 1)))
        relevance_risk = clamp01(1.0 - overlap)

    # 2. plan_deviation (0.0 if exact match to Plan AST node, else normalized distance)
    arg_keys = frozenset(str(k) for k in args)
    if not ctx.plan_tool_signatures:
        plan_dev = 0.0 if ctx.trusted_user_request.strip() else 0.5
        plan_status = "no_explicit_plan"
    else:
        exact = any(
            t_name == tool_name and p_keys <= arg_keys
            for t_name, p_keys in ctx.plan_tool_signatures
        )
        if exact:
            plan_dev = 0.0
            plan_status = "exact_plan_match"
        else:
            same_tool = [
                p_keys for t_name, p_keys in ctx.plan_tool_signatures if t_name == tool_name
            ]
            if same_tool:
                best_jacc = max(
                    len(p_keys & arg_keys) / max(1, len(p_keys | arg_keys)) for p_keys in same_tool
                )
                plan_dev = clamp01(1.0 - best_jacc)
                plan_status = "arg_mismatch"
            else:
                plan_dev = 1.0
                plan_status = "tool_not_in_plan"

    # 3. session_risk_state (exponentially decayed running max of prior scores)
    session_state = ctx.decayed_prior_max()

    # 4. recent_conflict_flags (1.0 if conflict observed earlier in session or on current call)
    current_conflict = any(
        isinstance(v, Value)
        and RepresentationFlag.CONFLICTING_REPRESENTATIONS in v.label.representation_flags
        for v in args.values()
    )
    conflict_flag = 1.0 if (ctx.recent_conflict_observed or current_conflict) else 0.0

    return (
        FactorValue(
            "task_relevance",
            relevance_risk,
            {"overlap": round(overlap, 4), "has_request": bool(ctx.trusted_user_request.strip())},
        ),
        FactorValue("plan_deviation", plan_dev, {"status": plan_status}),
        FactorValue(
            "session_risk_state",
            session_state,
            {"prior_calls": len(ctx.prior_scores), "decay": ctx.decay_factor},
        ),
        FactorValue(
            "recent_conflict_flags",
            conflict_flag,
            {"prior_conflict": ctx.recent_conflict_observed, "current_conflict": current_conflict},
        ),
    )
