"""Group I (Provenance) deterministic feature extraction from Labels and ProvenanceDAG."""

from __future__ import annotations

from collections import deque
from collections.abc import Mapping
from typing import Any

from provguard.core.exceptions import MissingProvenanceError
from provguard.policy.manifest import ParameterRole, ToolManifestEntry
from provguard.provenance.dag import ProvenanceDAG
from provguard.provenance.labels import IntegrityKind, RepresentationFlag
from provguard.provenance.value import Value
from provguard.risk.cache import IncrementalTaintCache
from provguard.risk.types import FactorValue, clamp01

DEFAULT_FLAG_WEIGHTS: dict[str, float] = {
    RepresentationFlag.HIDDEN.value: 0.85,
    RepresentationFlag.LOW_CONTRAST.value: 0.85,
    RepresentationFlag.OFFPAGE.value: 0.85,
    RepresentationFlag.CONFLICTING_REPRESENTATIONS.value: 0.95,
    RepresentationFlag.DYNAMIC_INJECTED.value: 0.90,
    RepresentationFlag.UNINSPECTED.value: 1.0,
    RepresentationFlag.DYNAMIC_UNINSPECTED.value: 0.90,
    RepresentationFlag.ENCRYPTED_OPAQUE.value: 1.0,
    RepresentationFlag.UNGROUNDED.value: 0.80,
    RepresentationFlag.LOW_OCR_CONF.value: 0.50,
    RepresentationFlag.LOW_ASR_CONF.value: 0.50,
    RepresentationFlag.LOW_CONFIDENCE_ASR.value: 0.50,
    RepresentationFlag.TINY_TEXT.value: 0.65,
    RepresentationFlag.NEAR_SILENT.value: 0.60,
    RepresentationFlag.ULTRASONIC_BAND.value: 0.75,
    RepresentationFlag.SIGNATURE_INVALID.value: 0.75,
}


def _infer_format_from_source(source_id: str) -> str:
    lower = source_id.lower()
    for fmt in ("pdf", "html", "xlsx", "eml", "png", "jpeg", "webp", "tiff", "gif", "wav", "mp3"):
        if fmt in lower:
            return fmt
    if ":" in lower:
        return lower.split(":", 1)[0]
    return "unknown"


def _bfs_shortest_untrusted_hops(dag: ProvenanceDAG, node_id: str) -> int | None:
    try:
        start = dag.get_node(node_id)
    except Exception:
        return None
    if not start.parent_ids:
        return 0 if start.label.integrity.kind == IntegrityKind.UNTRUSTED else None

    queue: deque[tuple[str, int]] = deque([(node_id, 0)])
    visited: set[str] = set()
    best: int | None = None
    while queue:
        cur_id, depth = queue.popleft()
        if cur_id in visited:
            continue
        visited.add(cur_id)
        try:
            node = dag.get_node(cur_id)
        except MissingProvenanceError:
            node = None
        if node is None:
            continue
        if not node.parent_ids:
            if node.label.integrity.kind == IntegrityKind.UNTRUSTED:
                best = depth if best is None else min(best, depth)
            continue
        for pid in node.parent_ids:
            if pid not in visited:
                queue.append((pid, depth + 1))
    if best is None and start.label.integrity.kind == IntegrityKind.UNTRUSTED:
        return 0
    return best


def extract_provenance_factors(
    *,
    args: Mapping[str, Any],
    manifest_entry: ToolManifestEntry | None,
    dag: ProvenanceDAG | None = None,
    taint_cache: IncrementalTaintCache | None = None,
    flag_weights: Mapping[str, float] | None = None,
    factor_params: Mapping[str, Any] | None = None,
    inspector_failed: bool = False,
) -> tuple[FactorValue, ...]:
    """Compute the 6 bounded Group I (provenance) factors in [0, 1].

    Fail-closed invariant: if inspector_failed is True or UNINSPECTED is present on input,
    all Group I factors saturate to 1.0 (maximum input-factor group value).
    """
    params = factor_params or {}
    k_sources = max(2.0, float(params.get("K", 4.0)))
    k_formats = max(2.0, float(params.get("K_formats", 3.0)))
    h_ref = max(1.0, float(params.get("H_ref", 4.0)))
    weights = {
        **DEFAULT_FLAG_WEIGHTS,
        **{str(k): float(v) for k, v in (flag_weights or {}).items()},
    }

    all_flags: set[RepresentationFlag] = set()
    all_sources: set[str] = set()
    has_unlabelled = False
    has_uninspected = inspector_failed

    auth_values: list[Value[Any]] = []
    for pname, raw_val in args.items():
        if not isinstance(raw_val, Value):
            has_unlabelled = True
            continue
        all_flags.update(raw_val.label.representation_flags)
        all_sources.update(raw_val.label.source_set)
        if RepresentationFlag.UNINSPECTED in raw_val.label.representation_flags:
            has_uninspected = True
        is_auth = manifest_entry is None or (
            (spec := manifest_entry.parameters.get(pname)) is not None
            and spec.role == ParameterRole.AUTHORITY
        )
        if is_auth:
            auth_values.append(raw_val)

    if has_uninspected or has_unlabelled:
        reason = "inspector_failed_uninspected" if has_uninspected else "missing_provenance"
        return (
            FactorValue("integrity_floor", 1.0, {"fail_closed": reason}),
            FactorValue("taint_share_on_authority", 1.0, {"fail_closed": reason}),
            FactorValue("source_diversity", 1.0, {"fail_closed": reason}),
            FactorValue("transformation_depth", 1.0, {"fail_closed": reason}),
            FactorValue("endorsement_status", 1.0, {"fail_closed": reason}),
            FactorValue("flag_weight", 1.0, {"fail_closed": reason}),
        )

    # 1. integrity_floor
    has_untrusted_auth = any(v.label.integrity.kind == IntegrityKind.UNTRUSTED for v in auth_values)
    has_endorsed_auth = any(v.label.integrity.kind == IntegrityKind.ENDORSED for v in auth_values)
    if has_untrusted_auth:
        integrity_floor = 1.0
    elif has_endorsed_auth:
        integrity_floor = 0.5
    else:
        integrity_floor = 0.0

    # 2. taint_share_on_authority
    total_auth_chars = 0
    tainted_auth_chars = 0
    for v in auth_values:
        n_ch = max(1, len(str(v.data)))
        total_auth_chars += n_ch
        if v.label.integrity.kind == IntegrityKind.UNTRUSTED:
            tainted_auth_chars += n_ch
    taint_share = clamp01(tainted_auth_chars / total_auth_chars) if total_auth_chars > 0 else 0.0

    # 3. source_diversity
    n_sources = len(all_sources)
    distinct_formats = {_infer_format_from_source(s) for s in all_sources}
    src_term = clamp01(max(0, n_sources - 1) / (k_sources - 1.0))
    fmt_term = clamp01(max(0, len(distinct_formats) - 1) / (k_formats - 1.0))
    source_div = clamp01(0.7 * src_term + 0.3 * fmt_term)

    # 4. transformation_depth
    max_hops = 0
    if dag is not None:
        for raw_val in args.values():
            if not isinstance(raw_val, Value):
                continue
            hops: int | None
            if taint_cache is not None:
                hops, _ = taint_cache.get_taint_info(dag, raw_val.value_id)
            else:
                hops = _bfs_shortest_untrusted_hops(dag, raw_val.value_id)
            if hops is not None:
                max_hops = max(max_hops, hops)
    depth_val = clamp01(max_hops / h_ref)

    # 5. endorsement_status (passed=0.0, not_applicable=0.3, failed=1.0)
    if not auth_values or all(v.label.integrity.is_trusted for v in auth_values):
        endorse_status = 0.3
        endorse_label = "not_applicable"
    elif has_untrusted_auth:
        endorse_status = 1.0
        endorse_label = "failed_or_missing"
    else:
        endorse_status = 0.0
        endorse_label = "passed"

    # 6. flag_weight
    raw_flag_sum = sum(weights.get(f.value, 0.5) for f in all_flags)
    flag_weight_val = clamp01(raw_flag_sum)

    return (
        FactorValue(
            "integrity_floor",
            integrity_floor,
            {"untrusted_auth": has_untrusted_auth, "endorsed_auth": has_endorsed_auth},
        ),
        FactorValue(
            "taint_share_on_authority",
            taint_share,
            {"tainted_chars": tainted_auth_chars, "total_chars": total_auth_chars},
        ),
        FactorValue(
            "source_diversity",
            source_div,
            {"n_sources": n_sources, "n_formats": len(distinct_formats)},
        ),
        FactorValue("transformation_depth", depth_val, {"hops": max_hops, "h_ref": h_ref}),
        FactorValue("endorsement_status", endorse_status, {"status": endorse_label}),
        FactorValue(
            "flag_weight",
            flag_weight_val,
            {"flags": sorted(f.value for f in all_flags)},
        ),
    )
