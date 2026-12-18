"""Tiered scrutiny pipeline and efficiency controls for SGCRS (Phase 3)."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from provguard.inspectors.models import Segment
from provguard.policy.approval import ApprovalService, BatchApprovalItemSpec, BatchApprovalView
from provguard.policy.endorsers import EndorsementContext, EndorserRegistry
from provguard.policy.manifest import ParameterRole, ToolManifestEntry
from provguard.provenance.dag import ProvenanceDAG
from provguard.provenance.labels import ConfidentialityLevel, IntegrityKind
from provguard.provenance.value import Value, strip_endorsement_if_flagged
from provguard.risk.features.content import extract_segment_content_features
from provguard.risk.scorer import EfficiencyFlags, RiskScorer
from provguard.risk.types import RiskAssessment, SessionRiskContext


@dataclass(frozen=True)
class LazyCheckCallbacks:
    """Optional expensive checks gated to T2+ when enable_lazy_checks=True."""

    run_dynamic_render: Callable[[], int] | None = None
    run_deep_reinspection: Callable[[], int] | None = None
    run_quarantined_reextraction: Callable[[], int] | None = None


@dataclass(frozen=True)
class TieredScrutinyResult:
    """Outcome of running SGCRS scoring + tier-gated scrutiny over a proposed tool call."""

    assessment: RiskAssessment
    resolved_args: dict[str, Any]
    endorser_attempts: int
    endorser_hits: int
    lazy_checks_executed: int
    llm_calls_made: int
    approvals_needed: int
    approvals_avoided: int


def warm_ingest_feature_cache(
    segments: Sequence[Segment],
    scorer: RiskScorer,
    *,
    enable_cache: bool = True,
) -> int:
    """Compute and cache Group X segment content features once at ingest."""
    if not enable_cache or not segments:
        return 0
    cache = getattr(scorer, "_feature_cache", None)
    visible_ref = " ".join(s.text for s in segments if s.visibility.value == "visible").strip()
    for seg in segments:
        extract_segment_content_features(
            seg,
            visible_reference_text=visible_ref,
            cache=cache,
            enable_cache=True,
        )
    return len(segments)


def _select_endorser_id(param_name: str, val: Value[Any]) -> str:
    if param_name == "amount":
        return "po_amount_matcher"
    if param_name == "currency":
        return "currency_whitelist"
    if param_name in ("date", "start_time"):
        return "date_window_matcher"
    if param_name == "iban":
        return "iban_checksum"
    if isinstance(val.data, str) and val.data.lower().startswith(("http://", "https://")):
        return "domain_allowlist"
    return "contacts_allowlist"


class TieredScrutinyController:
    """Coordinates T0-T3 scrutiny, lazy T2+ checks, and endorser/batch approval reduction."""

    def __init__(
        self,
        *,
        scorer: RiskScorer,
        endorsers: EndorserRegistry | None = None,
        efficiency: EfficiencyFlags | None = None,
    ) -> None:
        self._scorer = scorer
        self._endorsers = endorsers if endorsers is not None else EndorserRegistry()
        self._efficiency = efficiency if efficiency is not None else EfficiencyFlags()

    def process_call(
        self,
        *,
        tool_name: str,
        args: Mapping[str, Any],
        manifest_entry: ToolManifestEntry | None,
        segments: Sequence[Segment] = (),
        dag: ProvenanceDAG | None = None,
        endorsement_context: EndorsementContext | None = None,
        session_context: SessionRiskContext | None = None,
        destination_clearance: ConfidentialityLevel | None = None,
        inspector_failed: bool = False,
        lazy_callbacks: LazyCheckCallbacks | None = None,
    ) -> TieredScrutinyResult:
        """Score call, run tier-appropriate checks, and resolve benign authority args."""
        # Pre-check endorsement status if batching/endorsers enabled and T1/T3
        working_args = dict(args)
        assessment = self._scorer.score_call(
            tool_name=tool_name,
            args=working_args,
            manifest_entry=manifest_entry,
            segments=segments,
            dag=dag,
            endorsement_context=endorsement_context,
            session_context=session_context,
            destination_clearance=destination_clearance,
            inspector_failed=inspector_failed,
        )

        endorser_attempts = 0
        endorser_hits = 0
        approvals_avoided = 0

        # Run deterministic endorsers at T1..T3 when enabled, without weakening flags
        if (
            self._efficiency.enable_endorser_batching
            and endorsement_context is not None
            and manifest_entry is not None
            and not manifest_entry.is_read_only
            and assessment.tier in ("T1", "T2", "T3")
        ):
            for pname, spec in manifest_entry.parameters.items():
                if spec.role != ParameterRole.AUTHORITY or pname not in working_args:
                    continue
                val = working_args[pname]
                if not isinstance(val, Value):
                    continue
                cleaned, _ = strip_endorsement_if_flagged(val)
                if cleaned.label.integrity.kind == IntegrityKind.UNTRUSTED:
                    endorser_attempts += 1
                    eid = _select_endorser_id(pname, cleaned)
                    outcome = self._endorsers.run(eid, cleaned, context=endorsement_context)
                    if outcome.endorsed:
                        endorser_hits += 1
                        working_args[pname] = outcome.value

            if endorser_hits > 0:
                # Re-score after deterministic endorsement so benign endorsed calls drop tier
                new_assessment = self._scorer.score_call(
                    tool_name=tool_name,
                    args=working_args,
                    manifest_entry=manifest_entry,
                    segments=segments,
                    dag=dag,
                    endorsement_context=endorsement_context,
                    session_context=session_context,
                    destination_clearance=destination_clearance,
                    inspector_failed=inspector_failed,
                )
                if assessment.tier == "T3" and new_assessment.tier != "T3":
                    approvals_avoided = 1
                assessment = new_assessment

        # Lazy expensive checks: run ONLY at T2+ when enable_lazy_checks=True
        lazy_checks_executed = 0
        llm_calls_made = 0
        should_run_lazy = (not self._efficiency.enable_lazy_checks) or (
            assessment.tier in ("T2", "T3")
        )
        if should_run_lazy and lazy_callbacks is not None:
            if lazy_callbacks.run_dynamic_render is not None:
                lazy_checks_executed += 1
                llm_calls_made += int(lazy_callbacks.run_dynamic_render())
            if lazy_callbacks.run_deep_reinspection is not None:
                lazy_checks_executed += 1
                llm_calls_made += int(lazy_callbacks.run_deep_reinspection())
            if lazy_callbacks.run_quarantined_reextraction is not None:
                lazy_checks_executed += 1
                llm_calls_made += int(lazy_callbacks.run_quarantined_reextraction())

        needs_approval = 0
        if manifest_entry is not None and not manifest_entry.is_read_only:
            has_untrusted_auth = any(
                isinstance(working_args.get(p), Value)
                and working_args[p].label.integrity.kind == IntegrityKind.UNTRUSTED
                for p, s in manifest_entry.parameters.items()
                if s.role == ParameterRole.AUTHORITY
            )
            if assessment.tier in ("T2", "T3") or has_untrusted_auth:
                needs_approval = 1

        return TieredScrutinyResult(
            assessment=assessment,
            resolved_args=working_args,
            endorser_attempts=endorser_attempts,
            endorser_hits=endorser_hits,
            lazy_checks_executed=lazy_checks_executed,
            llm_calls_made=llm_calls_made,
            approvals_needed=needs_approval,
            approvals_avoided=approvals_avoided,
        )

    @staticmethod
    def create_batched_approvals(
        approval_service: ApprovalService,
        items: Sequence[BatchApprovalItemSpec],
        *,
        actor: str = "sgcrs_batch",
    ) -> BatchApprovalView:
        """Group T3 pending items into one UX batch while binding per-item SHA-256 hashes."""
        return approval_service.create_batch_requests(items, actor=actor)
