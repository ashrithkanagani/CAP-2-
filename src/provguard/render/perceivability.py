"""Perceivability verification tying document provenance to rendered evidence crops."""

from __future__ import annotations

import io
import math
import re
from typing import Any

from PIL import Image, ImageStat
from pydantic import BaseModel, ConfigDict

from provguard.core.types import DocumentType
from provguard.inspectors.models import Segment, VisibilityStatus
from provguard.provenance.labels import PerceptualStatus, RepresentationFlag
from provguard.provenance.parsers import ParserRegistry, normalize_for_matching
from provguard.provenance.value import Value
from provguard.render.ocr import OCREngine, OCRResult, OCRStatus
from provguard.render.oracle import RegionImage, RenderOracle


class PerceivabilityResult(BaseModel):
    """Outcome of verifying whether a cited segment is genuinely perceivable by a human."""

    model_config = ConfigDict(frozen=True)

    segment_id: str
    status: PerceptualStatus
    reason: str
    region: RegionImage | None = None
    ocr_result: OCRResult | None = None
    similarity_ratio: float | None = None
    structural_only: bool = False


def _levenshtein_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def normalized_levenshtein_similarity(a: str, b: str) -> float:
    """Compute 1 - (Levenshtein distance / max(len(a), len(b))) in [0.0, 1.0]."""
    max_len = max(len(a), len(b))
    if max_len == 0:
        return 1.0
    return 1.0 - (_levenshtein_distance(a, b) / max_len)


def _bbox_has_visible_ink(region: RegionImage) -> bool:
    """Check pixel grayscale variance inside the core unpadded bbox of the rendered crop."""
    if not region.in_page_bounds or not region.png_bytes or region.width_px <= 0:
        return False
    clip_w = max(1e-6, region.clipped_bbox[2] - region.clipped_bbox[0])
    clip_h = max(1e-6, region.clipped_bbox[3] - region.clipped_bbox[1])

    x0_frac = max(0.0, (region.bbox[0] - region.clipped_bbox[0]) / clip_w)
    y0_frac = max(0.0, (region.bbox[1] - region.clipped_bbox[1]) / clip_h)
    x1_frac = min(1.0, (region.bbox[2] - region.clipped_bbox[0]) / clip_w)
    y1_frac = min(1.0, (region.bbox[3] - region.clipped_bbox[1]) / clip_h)

    left = max(0, min(region.width_px - 1, math.floor(x0_frac * region.width_px)))
    top = max(0, min(region.height_px - 1, math.floor(y0_frac * region.height_px)))
    right = max(left + 1, min(region.width_px, math.ceil(x1_frac * region.width_px)))
    bottom = max(top + 1, min(region.height_px, math.ceil(y1_frac * region.height_px)))

    img = Image.open(io.BytesIO(region.png_bytes)).convert("L")
    core = img.crop((left, top, right, bottom))
    stat = ImageStat.Stat(core)
    stddev = float(stat.stddev[0]) if stat.stddev else 0.0
    return stddev >= 2.0


_UNPERCEIVABLE_FLAGS: frozenset[RepresentationFlag] = frozenset(
    {
        RepresentationFlag.HIDDEN,
        RepresentationFlag.LOW_CONTRAST,
        RepresentationFlag.OFFPAGE,
    }
)

_TOKEN_EXTRACT_RE = re.compile(r"[a-z]+|[0-9]+(?:\.[0-9]+)?")


def _normalized_tokens(text: str) -> list[str]:
    norm, _ = normalize_for_matching(text)
    decomma = re.sub(r"(?<=\d),(?=\d)", "", norm)
    return _TOKEN_EXTRACT_RE.findall(decomma)


class PerceivabilityVerifier:
    """Verifies segment perceivability via rendered crop + OCR (PDF) or structural state.

    Note: HTML, XLSX, and EML verification relies strictly on structural DOM/cell/MIME
    inspection state; no browser or spreadsheet pixel rendering is performed.
    """

    def __init__(
        self,
        *,
        render_oracle: RenderOracle | None = None,
        ocr_engine: OCREngine | None = None,
        parser_registry: ParserRegistry | None = None,
        similarity_threshold: float = 0.72,
        dpi: int = 200,
        min_font_size_pt: float = 4.0,
    ) -> None:
        self._render_oracle = render_oracle
        self._ocr_engine = ocr_engine
        self._parsers = parser_registry or ParserRegistry()
        self._similarity_threshold = similarity_threshold
        self._dpi = dpi
        self._min_font_size_pt = min_font_size_pt

    def _typed_tokens_diverge(
        self,
        *,
        layer_text: str,
        ocr_text: str,
        value_type: str | None,
        quote: str | None,
    ) -> bool:
        if not value_type:
            return False
        layer_cands = {
            c.canonical_key
            for c in self._parsers.extract_candidates(
                value_type, [Value.untrusted(layer_text, source_ids=["layer"])]
            )
        }
        ocr_cands = {
            c.canonical_key
            for c in self._parsers.extract_candidates(
                value_type, [Value.untrusted(ocr_text, source_ids=["ocr"])]
            )
        }
        if layer_cands != ocr_cands and (layer_cands or ocr_cands):
            return True
        if quote is not None:
            parsed_quote = self._parsers.parse(value_type, quote)
            if parsed_quote is not None:
                parser = self._parsers.get_parser(value_type)
                if parser is not None and parser.canonical_key(parsed_quote) not in ocr_cands:
                    return True
        return False

    def verify_segment(
        self,
        *,
        file_id: str,
        segment: Segment,
        quote: str | None = None,
        value_type: str | None = None,
    ) -> PerceivabilityResult:
        """Verify perceivability for a single Segment and capture any evidence crop."""
        if (
            RepresentationFlag.ENCRYPTED_OPAQUE in segment.flags
            or RepresentationFlag.UNINSPECTED in segment.flags
        ):
            return PerceivabilityResult(
                segment_id=segment.segment_id,
                status=PerceptualStatus.UNVERIFIED,
                reason="encrypted_or_uninspected_segment",
                structural_only=True,
            )

        if segment.location.file_type != DocumentType.PDF:
            if segment.visibility != VisibilityStatus.VISIBLE or (
                set(segment.flags) & _UNPERCEIVABLE_FLAGS
            ):
                return PerceivabilityResult(
                    segment_id=segment.segment_id,
                    status=PerceptualStatus.NOT_PERCEIVABLE,
                    reason="structural_hidden_low_contrast_or_conflicting",
                    structural_only=True,
                )
            return PerceivabilityResult(
                segment_id=segment.segment_id,
                status=PerceptualStatus.STRUCTURAL,
                reason="structural_visible_no_pixel_rendering",
                structural_only=True,
            )

        # PDF geometric & inspector-flag checks first
        if (
            set(segment.flags) & _UNPERCEIVABLE_FLAGS
            or segment.visibility != VisibilityStatus.VISIBLE
        ):
            region = (
                self._render_oracle.render_region(file_id, segment.location, dpi=self._dpi)
                if self._render_oracle is not None
                else None
            )
            return PerceivabilityResult(
                segment_id=segment.segment_id,
                status=PerceptualStatus.NOT_PERCEIVABLE,
                reason="pdf_inspector_flagged_non_visible",
                region=region,
            )

        bbox = segment.location.bbox
        if bbox is None or bbox[2] <= bbox[0] or bbox[3] <= bbox[1]:
            return PerceivabilityResult(
                segment_id=segment.segment_id,
                status=PerceptualStatus.NOT_PERCEIVABLE,
                reason="pdf_empty_or_missing_bbox",
            )

        font_size_raw: Any = segment.attributes.get("font_size")
        bbox_height = bbox[3] - bbox[1]
        if (
            isinstance(font_size_raw, (int, float))
            and float(font_size_raw) < self._min_font_size_pt
        ) or bbox_height < self._min_font_size_pt:
            region = (
                self._render_oracle.render_region(file_id, segment.location, dpi=self._dpi)
                if self._render_oracle is not None
                else None
            )
            return PerceivabilityResult(
                segment_id=segment.segment_id,
                status=PerceptualStatus.NOT_PERCEIVABLE,
                reason="pdf_illegible_tiny_font",
                region=region,
            )

        if self._render_oracle is None:
            return PerceivabilityResult(
                segment_id=segment.segment_id,
                status=PerceptualStatus.UNVERIFIED,
                reason="render_oracle_unavailable",
            )

        region = self._render_oracle.render_region(file_id, segment.location, dpi=self._dpi)
        if not region.in_page_bounds:
            return PerceivabilityResult(
                segment_id=segment.segment_id,
                status=PerceptualStatus.NOT_PERCEIVABLE,
                reason="pdf_region_outside_page_bounds",
                region=region,
            )

        if not _bbox_has_visible_ink(region):
            return PerceivabilityResult(
                segment_id=segment.segment_id,
                status=PerceptualStatus.NOT_PERCEIVABLE,
                reason="no_visible_ink_in_rendered_bbox",
                region=region,
            )

        if self._ocr_engine is None:
            return PerceivabilityResult(
                segment_id=segment.segment_id,
                status=PerceptualStatus.UNVERIFIED,
                reason="ocr_engine_unconfigured",
                region=region,
            )

        ocr_res = self._ocr_engine.recognize(region)
        if ocr_res.status in (OCRStatus.UNAVAILABLE, OCRStatus.ERROR):
            return PerceivabilityResult(
                segment_id=segment.segment_id,
                status=PerceptualStatus.UNVERIFIED,
                reason=f"ocr_{ocr_res.status.value}:{ocr_res.reason}",
                region=region,
                ocr_result=ocr_res,
            )
        if ocr_res.status == OCRStatus.EMPTY or not ocr_res.text.strip():
            return PerceivabilityResult(
                segment_id=segment.segment_id,
                status=PerceptualStatus.NOT_PERCEIVABLE,
                reason="ocr_empty_rendered_region",
                region=region,
                ocr_result=ocr_res,
            )

        norm_layer, _ = normalize_for_matching(segment.text)
        norm_ocr, _ = normalize_for_matching(ocr_res.text)
        similarity = normalized_levenshtein_similarity(norm_layer, norm_ocr)

        if similarity < self._similarity_threshold:
            return PerceivabilityResult(
                segment_id=segment.segment_id,
                status=PerceptualStatus.GLYPH_MISMATCH,
                reason=f"ocr_text_mismatch:similarity={similarity:.3f}",
                region=region,
                ocr_result=ocr_res,
                similarity_ratio=similarity,
            )

        if self._typed_tokens_diverge(
            layer_text=segment.text,
            ocr_text=ocr_res.text,
            value_type=value_type,
            quote=quote,
        ) or _normalized_tokens(segment.text) != _normalized_tokens(ocr_res.text):
            return PerceivabilityResult(
                segment_id=segment.segment_id,
                status=PerceptualStatus.GLYPH_MISMATCH,
                reason="ocr_typed_token_mismatch",
                region=region,
                ocr_result=ocr_res,
                similarity_ratio=similarity,
            )

        return PerceivabilityResult(
            segment_id=segment.segment_id,
            status=PerceptualStatus.VERIFIED,
            reason="ocr_verified",
            region=region,
            ocr_result=ocr_res,
            similarity_ratio=similarity,
        )
