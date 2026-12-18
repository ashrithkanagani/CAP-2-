"""Deterministic GroundingVerifier and LabelingStrategy implementations."""

from __future__ import annotations

import hashlib
import math
from collections.abc import Sequence
from enum import StrEnum
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field

from provguard.provenance.labels import (
    Label,
    PerceptualStatus,
    RepresentationFlag,
    SelectionInfluence,
    join_labels,
    join_perceptual_status,
)
from provguard.provenance.parsers import (
    ParsedCandidate,
    ParserRegistry,
    normalize_for_matching,
)
from provguard.provenance.value import Value, require_labelled


class EvidenceRefProtocol(Protocol):
    """Minimal protocol satisfied by EvidenceRef (avoids provenance -> runtime cycle)."""

    @property
    def segment_id(self) -> str: ...

    @property
    def quote(self) -> str: ...


class GroundingStatus(StrEnum):
    """Outcome of deterministic evidence grounding verification."""

    VERIFIED = "verified"
    UNGROUNDED = "ungrounded"


class GroundingResult(BaseModel):
    """Structured result emitted by GroundingVerifier."""

    model_config = ConfigDict(frozen=True)

    status: GroundingStatus
    cited_segment_ids: tuple[str, ...] = ()
    candidate_count: int = Field(default=0, ge=0)
    candidate_values: tuple[str, ...] = ()
    influence: SelectionInfluence | None = None
    nfkc_modified: bool = False
    reasons: tuple[str, ...] = ()


def _segment_id_lookup(segments: Sequence[Value[str]]) -> dict[str, Value[str]]:
    mapping: dict[str, Value[str]] = {}
    for seg in segments:
        checked = require_labelled(seg)
        for sid in checked.label.source_set:
            mapping[sid] = checked
        mapping[checked.value_id] = checked
    return mapping


def _compute_selection_bits(candidate_count: int) -> int:
    if candidate_count <= 1:
        return 0
    return math.ceil(math.log2(candidate_count))


class GroundingVerifier:
    """Deterministic checker validating extracted values against verbatim segment quotes."""

    def __init__(self, parser_registry: ParserRegistry | None = None) -> None:
        self._registry = parser_registry or ParserRegistry()

    def verify(
        self,
        *,
        field_name: str,
        value: Any,
        value_type: str | None,
        evidence: Sequence[EvidenceRefProtocol],
        segments: Sequence[Value[str]],
    ) -> GroundingResult:
        """Verify value against cited segment_ids, NFKC quotes, parser equality, and candidates."""
        if not segments:
            return GroundingResult(
                status=GroundingStatus.UNGROUNDED,
                reasons=("no_input_segments",),
            )
        if not evidence:
            return GroundingResult(
                status=GroundingStatus.UNGROUNDED,
                reasons=("missing_evidence",),
            )

        seg_lookup = _segment_id_lookup(segments)
        parser = self._registry.get_parser(value_type) if value_type else None
        candidates: list[ParsedCandidate] = (
            self._registry.extract_candidates(value_type, segments) if value_type else []
        )
        candidate_keys = tuple(c.canonical_key for c in candidates)
        all_cand_sources = (
            frozenset().union(*(c.segment_ids for c in candidates)) if candidates else frozenset()
        )

        reasons: list[str] = []
        cited_ids: list[str] = []
        nfkc_modified = False

        canonical_value_key: str | None = None
        list_items: list[str] | None = None
        if isinstance(value, (list, tuple)):
            list_items = [normalize_for_matching(str(item))[0] for item in value]
            canonical_value_key = "|".join(list_items)
        elif parser is not None:
            parsed_val = parser.parse(value)
            if parsed_val is None:
                reasons.append(f"value_unparseable_as:{value_type}")
            else:
                canonical_value_key = parser.canonical_key(parsed_val)
        else:
            norm_val, val_nfkc = normalize_for_matching(str(value))
            nfkc_modified = nfkc_modified or val_nfkc
            canonical_value_key = norm_val

        for ref in evidence:
            seg = seg_lookup.get(ref.segment_id)
            if seg is None:
                reasons.append(f"unknown_segment_id:{ref.segment_id}")
                continue

            norm_seg, seg_nfkc = normalize_for_matching(seg.data)
            norm_quote, quote_nfkc = normalize_for_matching(ref.quote)
            nfkc_modified = nfkc_modified or seg_nfkc or quote_nfkc

            if not norm_quote or norm_quote not in norm_seg:
                reasons.append(f"quote_not_found_in_segment:{ref.segment_id}")
                continue

            if list_items is not None:
                if not all(item in norm_quote for item in list_items):
                    reasons.append("quote_does_not_cover_list_values")
                    continue
            elif parser is not None and canonical_value_key is not None:
                parsed_quote = parser.parse(ref.quote)
                if parsed_quote is None:
                    reasons.append(f"quote_unparseable_as:{value_type}")
                    continue
                quote_key = parser.canonical_key(parsed_quote)
                if quote_key != canonical_value_key:
                    reasons.append(f"quote_value_mismatch:{quote_key}!={canonical_value_key}")
                    continue
            elif parser is None and canonical_value_key is not None:
                if norm_quote != canonical_value_key and canonical_value_key not in norm_quote:
                    reasons.append("quote_does_not_support_value")
                    continue

            if ref.segment_id not in cited_ids:
                cited_ids.append(ref.segment_id)

        if parser is not None and canonical_value_key is not None and candidates:
            if canonical_value_key not in candidate_keys:
                reasons.append(f"value_not_in_candidate_set:{canonical_value_key}")

        if reasons or not cited_ids:
            return GroundingResult(
                status=GroundingStatus.UNGROUNDED,
                cited_segment_ids=tuple(cited_ids),
                candidate_count=len(candidates),
                candidate_values=candidate_keys,
                nfkc_modified=nfkc_modified,
                reasons=tuple(reasons or ("no_valid_citations",)),
            )

        cand_count = max(1, len(candidates)) if value_type else 1
        bits = _compute_selection_bits(cand_count)
        cand_sources = (
            all_cand_sources
            if all_cand_sources
            else frozenset().union(*(seg_lookup[sid].label.source_set for sid in cited_ids))
        )
        sel_digest = hashlib.sha256(
            "|".join(
                [
                    field_name,
                    value_type or "text",
                    canonical_value_key or "",
                    *sorted(cited_ids),
                    *sorted(candidate_keys),
                ]
            ).encode("utf-8")
        ).hexdigest()[:16]
        influence = SelectionInfluence(
            selection_id=f"sel:{field_name}:{sel_digest}",
            bits=bits,
            candidate_sources=cand_sources,
        )
        return GroundingResult(
            status=GroundingStatus.VERIFIED,
            cited_segment_ids=tuple(cited_ids),
            candidate_count=cand_count,
            candidate_values=candidate_keys,
            influence=influence,
            nfkc_modified=nfkc_modified,
            reasons=(),
        )


class LabelingStrategy(Protocol):
    """Strategy determining how extracted fields inherit provenance labels."""

    def assign_label(
        self,
        *,
        segments: Sequence[Value[str]],
        grounding: GroundingResult | None,
        perceptual_status: PerceptualStatus | None = None,
    ) -> tuple[Label, tuple[str, ...]]:
        """Return (label, parent_value_ids) for an extracted value."""
        ...


class JoinAllLabelingStrategy:
    """Baseline labeling strategy: output label equals join of all input segment labels."""

    def assign_label(
        self,
        *,
        segments: Sequence[Value[str]],
        grounding: GroundingResult | None,
        perceptual_status: PerceptualStatus | None = None,
    ) -> tuple[Label, tuple[str, ...]]:
        del grounding, perceptual_status
        checked = [require_labelled(s) for s in segments]
        return join_labels(s.label for s in checked), tuple(s.value_id for s in checked)


class GroundedLabelingStrategy:
    """Precision labeling strategy: cited labels + SelectionInfluence on VERIFIED, else fallback."""

    def assign_label(
        self,
        *,
        segments: Sequence[Value[str]],
        grounding: GroundingResult | None,
        perceptual_status: PerceptualStatus | None = None,
    ) -> tuple[Label, tuple[str, ...]]:
        checked = [require_labelled(s) for s in segments]
        all_label = join_labels(s.label for s in checked)
        all_parents = tuple(s.value_id for s in checked)
        p_status = (
            join_perceptual_status(all_label.perceptual_status, perceptual_status)
            if perceptual_status is not None
            else all_label.perceptual_status
        )

        if grounding is None or grounding.status != GroundingStatus.VERIFIED:
            fallback = Label(
                integrity=all_label.integrity,
                confidentiality=all_label.confidentiality,
                representation_flags=all_label.representation_flags
                | frozenset({RepresentationFlag.UNGROUNDED}),
                source_set=all_label.source_set,
                influence=all_label.influence,
                perceptual_status=p_status,
            )
            return fallback, all_parents

        lookup = _segment_id_lookup(checked)
        cited_segments: list[Value[str]] = []
        seen_ids: set[str] = set()
        for sid in grounding.cited_segment_ids:
            seg = lookup.get(sid)
            if seg is not None and seg.value_id not in seen_ids:
                seen_ids.add(seg.value_id)
                cited_segments.append(seg)

        if not cited_segments:
            fallback = Label(
                integrity=all_label.integrity,
                confidentiality=all_label.confidentiality,
                representation_flags=all_label.representation_flags
                | frozenset({RepresentationFlag.UNGROUNDED}),
                source_set=all_label.source_set,
                influence=all_label.influence,
                perceptual_status=p_status,
            )
            return fallback, all_parents

        base_label = join_labels(s.label for s in cited_segments)
        final_p_status = (
            join_perceptual_status(base_label.perceptual_status, perceptual_status)
            if perceptual_status is not None
            else base_label.perceptual_status
        )
        extra_influence = (
            frozenset({grounding.influence}) if grounding.influence is not None else frozenset()
        )
        return (
            Label(
                integrity=base_label.integrity,
                confidentiality=base_label.confidentiality,
                representation_flags=base_label.representation_flags,
                source_set=base_label.source_set,
                influence=base_label.influence | extra_influence,
                perceptual_status=final_p_status,
            ),
            tuple(s.value_id for s in cited_segments),
        )
