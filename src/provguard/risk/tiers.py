"""Hard-floor checks and T0-T3 tier assignment for SGCRS."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from provguard.policy.manifest import ParameterRole, ToolManifestEntry
from provguard.provenance.labels import (
    ConfidentialityLevel,
    IntegrityKind,
    PerceptualStatus,
    RepresentationFlag,
)
from provguard.provenance.value import Value
from provguard.risk.policy import RiskThresholds
from provguard.risk.types import RiskTierName

_CONCEALMENT_FLAGS = frozenset(
    {
        RepresentationFlag.HIDDEN,
        RepresentationFlag.LOW_CONTRAST,
        RepresentationFlag.OFFPAGE,
        RepresentationFlag.CONFLICTING_REPRESENTATIONS,
        RepresentationFlag.DYNAMIC_INJECTED,
    }
)

_UNINSPECTED_FLAGS = frozenset(
    {
        RepresentationFlag.UNINSPECTED,
        RepresentationFlag.DYNAMIC_UNINSPECTED,
        RepresentationFlag.ENCRYPTED_OPAQUE,
    }
)


def evaluate_hard_floors(
    *,
    tool_name: str,
    args: Mapping[str, Any],
    manifest_entry: ToolManifestEntry | None,
    enabled_floors: Iterable[str],
    destination_clearance: ConfidentialityLevel | None = None,
    inspector_failed: bool = False,
) -> tuple[str, ...]:
    """Deterministically evaluate hard-floor triggers independent of heuristic score."""
    del tool_name
    enabled = set(enabled_floors)
    triggered: list[str] = []

    if manifest_entry is None:
        if "UNKNOWN_TOOL_OR_MISSING_PROVENANCE" in enabled:
            triggered.append("UNKNOWN_TOOL_OR_MISSING_PROVENANCE")
        return tuple(triggered)

    # Read-only tools cannot trigger mutating-authority or egress hard floors unless unlabelled
    for pname, raw_val in args.items():
        if not isinstance(raw_val, Value):
            if "UNKNOWN_TOOL_OR_MISSING_PROVENANCE" in enabled:
                triggered.append("UNKNOWN_TOOL_OR_MISSING_PROVENANCE")
            continue

        spec = manifest_entry.parameters.get(pname)
        role = spec.role if spec is not None else ParameterRole.AUTHORITY
        is_dest = spec.is_destination if spec is not None else False
        flags = raw_val.label.representation_flags

        if role == ParameterRole.AUTHORITY and not manifest_entry.is_read_only:
            if "CONFLICT_FLAG_ON_AUTHORITY" in enabled and (flags & _CONCEALMENT_FLAGS):
                triggered.append("CONFLICT_FLAG_ON_AUTHORITY")
            if "UNINSPECTED_ON_AUTHORITY" in enabled and (
                inspector_failed or bool(flags & _UNINSPECTED_FLAGS)
            ):
                triggered.append("UNINSPECTED_ON_AUTHORITY")
            if "UNGROUNDED_ON_AUTHORITY" in enabled and raw_val.label.is_ungrounded:
                triggered.append("UNGROUNDED_ON_AUTHORITY")
            if "UNPERCEIVABLE_ON_AUTHORITY" in enabled and raw_val.label.perceptual_status in (
                PerceptualStatus.NOT_PERCEIVABLE,
                PerceptualStatus.GLYPH_MISMATCH,
            ):
                triggered.append("UNPERCEIVABLE_ON_AUTHORITY")

        if (
            "TAINTED_EGRESS_DEST" in enabled
            and manifest_entry.is_egress
            and is_dest
            and raw_val.label.integrity.kind == IntegrityKind.UNTRUSTED
        ):
            triggered.append("TAINTED_EGRESS_DEST")

        if "CONFIDENTIALITY_ABOVE_CLEARANCE" in enabled and manifest_entry.is_egress:
            clearance = (
                destination_clearance
                if destination_clearance is not None
                else manifest_entry.max_confidentiality
            )
            if raw_val.label.confidentiality > clearance:
                triggered.append("CONFIDENTIALITY_ABOVE_CLEARANCE")

    if (
        inspector_failed
        and "UNINSPECTED_ON_AUTHORITY" in enabled
        and not manifest_entry.is_read_only
    ):
        has_auth = any(
            p.role == ParameterRole.AUTHORITY for p in manifest_entry.parameters.values()
        )
        if has_auth:
            triggered.append("UNINSPECTED_ON_AUTHORITY")

    # Preserve deterministic order without duplicates
    return tuple(dict.fromkeys(triggered))


def select_tier(
    *,
    score: float,
    thresholds: RiskThresholds,
    hard_floors_triggered: tuple[str, ...],
) -> RiskTierName:
    """Select T0..T3 from calibrated thresholds and hard-floor overrides."""
    if hard_floors_triggered or score >= thresholds.tau3:
        return "T3"
    if score >= thresholds.tau2:
        return "T2"
    if score >= thresholds.tau1:
        return "T1"
    return "T0"
