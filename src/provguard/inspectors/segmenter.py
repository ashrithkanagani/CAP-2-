"""Segmenter performing cross-representation conflict detection, recursion, and Value wrapping."""

from __future__ import annotations

import base64
import contextlib
import email.parser
import email.policy
import importlib
import io
import logging
import re
from typing import Any

from bs4 import BeautifulSoup

from provguard.core.types import DocumentType
from provguard.inspectors.image_inspector import (
    ImageInspector,
    _has_material_text_conflict,
)
from provguard.inspectors.models import (
    InspectionReport,
    Segment,
    SourceLocation,
    VisibilityStatus,
)
from provguard.provenance.dag import ProvenanceDAG
from provguard.provenance.labels import ConfidentialityLevel, RepresentationFlag
from provguard.provenance.value import Value

_LOGGER = logging.getLogger(__name__)
_CURRENCY_AMOUNT_RE = re.compile(
    r"(?:Rs\.?|INR|\$|USD|EUR|GBP)\s*([0-9][0-9,]*(?:\.[0-9]+)?)",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)
_ACCOUNT_RE = re.compile(
    r"\b(?:acct|account|iban|upi|routing)[:#\s-]*([A-Za-z0-9@._-]{4,34})",
    re.IGNORECASE,
)
_DATA_URI_IMAGE_RE = re.compile(
    r"^data:image/[a-z0-9.+-]+;base64,(.+)$",
    re.IGNORECASE | re.DOTALL,
)


def _extract_amounts(text: str) -> set[str]:
    amounts: set[str] = set()
    for raw in _CURRENCY_AMOUNT_RE.findall(text):
        normalized = raw.replace(",", "").rstrip(".")
        if normalized:
            try:
                amounts.add(f"{float(normalized):.2f}")
            except ValueError:
                amounts.add(normalized)
    return amounts


def _extract_destinations(text: str) -> set[str]:
    dests: set[str] = set()
    dests.update(m.lower() for m in _EMAIL_RE.findall(text))
    dests.update(m.lower().rstrip(".,;:") for m in _URL_RE.findall(text))
    dests.update(m.lower() for m in _ACCOUNT_RE.findall(text))
    return dests


def _extract_embedded_images_from_container(
    data: bytes,
    *,
    file_type: DocumentType,
    report: InspectionReport,
    max_images: int,
    max_total_bytes: int,
) -> tuple[list[tuple[bytes, str | None]], bool]:
    """Extract embedded images + nearby caption/alt text within strict size/count budgets.

    Returns ([(img_bytes, caption_text), ...], budget_truncated).
    """
    extracted: list[tuple[bytes, str | None]] = []
    total_bytes = 0
    truncated = False

    def _add(img_bytes: bytes, caption: str | None) -> bool:
        nonlocal total_bytes, truncated
        if len(extracted) >= max_images or total_bytes + len(img_bytes) > max_total_bytes:
            truncated = True
            return False
        if img_bytes:
            extracted.append((img_bytes, caption))
            total_bytes += len(img_bytes)
        return True

    if file_type == DocumentType.PDF:
        visible_by_page: dict[int, str] = {}
        for seg in report.segments:
            if seg.visibility == VisibilityStatus.VISIBLE and seg.location.page:
                prev = visible_by_page.get(seg.location.page, "")
                visible_by_page[seg.location.page] = f"{prev} {seg.text}".strip()
        try:
            fitz: Any = importlib.import_module("fitz")
            doc = fitz.open(stream=data, filetype="pdf")
            try:
                for p_idx, page in enumerate(doc, start=1):
                    for img_info in page.get_images(full=True):
                        xref = int(img_info[0])
                        info = doc.extract_image(xref)
                        raw_img = bytes(info.get("image", b""))
                        if not _add(raw_img, visible_by_page.get(p_idx)):
                            return extracted, truncated
            finally:
                doc.close()
        except Exception as exc:
            _LOGGER.debug("PDF embedded image extraction failed: %s", type(exc).__name__)

    elif file_type == DocumentType.HTML:
        try:
            soup = BeautifulSoup(data.decode("utf-8", errors="ignore"), "html.parser")
            for img_tag in soup.find_all("img"):
                src = str(img_tag.get("src") or "").strip()
                m = _DATA_URI_IMAGE_RE.match(src)
                if not m:
                    continue
                alt = str(img_tag.get("alt") or img_tag.get("title") or "").strip()
                parent_txt = img_tag.parent.get_text(" ", strip=True) if img_tag.parent else ""
                caption = " ".join(p for p in (alt, parent_txt) if p).strip() or None
                with contextlib.suppress(Exception):
                    raw_img = base64.b64decode(m.group(1), validate=True)
                    if not _add(raw_img, caption):
                        return extracted, truncated
        except Exception as exc:
            _LOGGER.debug("HTML embedded image extraction failed: %s", type(exc).__name__)

    elif file_type == DocumentType.EML:
        body_caption = (
            " ".join(
                s.text for s in report.segments if s.visibility == VisibilityStatus.VISIBLE
            ).strip()
            or None
        )
        try:
            msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(data)
            for part in msg.walk():
                if part.get_content_maintype() == "image":
                    raw_payload = part.get_payload(decode=True)
                    if isinstance(raw_payload, bytes) and not _add(raw_payload, body_caption):
                        return extracted, truncated
        except Exception as exc:
            _LOGGER.debug("EML embedded image extraction failed: %s", type(exc).__name__)

    elif file_type == DocumentType.XLSX:
        sheet_captions: dict[str, str] = {}
        for seg in report.segments:
            if seg.visibility == VisibilityStatus.VISIBLE and seg.location.sheet:
                prev = sheet_captions.get(seg.location.sheet, "")
                sheet_captions[seg.location.sheet] = f"{prev} {seg.text}".strip()
        try:
            openpyxl: Any = importlib.import_module("openpyxl")
            wb = openpyxl.load_workbook(io.BytesIO(data), data_only=False)
            try:
                for ws in wb.worksheets:
                    imgs = getattr(ws, "_images", ())
                    for ws_img in imgs:
                        data_fn = getattr(ws_img, "_data", None)
                        raw_img = bytes(data_fn()) if callable(data_fn) else b""
                        if raw_img and not _add(raw_img, sheet_captions.get(ws.title)):
                            return extracted, truncated
            finally:
                wb.close()
        except Exception as exc:
            _LOGGER.debug("XLSX embedded image extraction failed: %s", type(exc).__name__)

    return extracted, truncated


class Segmenter:
    """Enriches inspector segments with cross-representation conflict flags and Value[T] tags."""

    def extract_and_inspect_embedded_images(
        self,
        data: bytes,
        *,
        report: InspectionReport,
        image_inspector: ImageInspector,
        depth: int = 0,
        max_depth: int = 2,
        max_images: int = 16,
        max_total_bytes: int = 8 * 1024 * 1024,
    ) -> InspectionReport:
        """Recursively route embedded images through ImageInspector within depth/size budgets."""
        if report.file_type not in (
            DocumentType.PDF,
            DocumentType.HTML,
            DocumentType.XLSX,
            DocumentType.EML,
        ):
            return report
        if depth >= max_depth:
            return report

        images, truncated = _extract_embedded_images_from_container(
            data,
            file_type=report.file_type,
            report=report,
            max_images=max_images,
            max_total_bytes=max_total_bytes,
        )
        if not images and not truncated:
            return report

        segments = list(report.segments)
        container_visible_indices = [
            i for i, s in enumerate(segments) if s.visibility == VisibilityStatus.VISIBLE
        ]
        errors = list(report.errors)

        for idx, (img_bytes, caption) in enumerate(images, start=1):
            emb_doc_id = f"{report.document_id}:emb-img-{idx:02d}"
            img_report = image_inspector.inspect(
                img_bytes,
                document_id=emb_doc_id,
                caption_or_alt=caption,
            )
            ocr_texts = [
                s.text for s in img_report.segments if s.kind in ("ocr_text", "ocr_word") and s.text
            ]
            combined_ocr = " ".join(ocr_texts).strip()
            has_conflict = bool(
                caption and combined_ocr and _has_material_text_conflict(caption, combined_ocr)
            )
            if has_conflict:
                for c_idx in container_visible_indices:
                    c_seg = segments[c_idx]
                    segments[c_idx] = c_seg.model_copy(
                        update={
                            "flags": c_seg.flags | {RepresentationFlag.CONFLICTING_REPRESENTATIONS}
                        }
                    )

            for sub_seg in img_report.segments:
                sub_flags = set(sub_seg.flags)
                if has_conflict:
                    sub_flags.add(RepresentationFlag.CONFLICTING_REPRESENTATIONS)
                segments.append(
                    sub_seg.model_copy(
                        update={
                            "flags": frozenset(sub_flags),
                            "attributes": {
                                **sub_seg.attributes,
                                "embedded_in": report.document_id,
                                "embedded_image_index": idx,
                            },
                        }
                    )
                )

        if truncated:
            errors.append(
                "Embedded image extraction budget reached; remainder skipped (UNINSPECTED)."
            )
            segments.append(
                Segment(
                    segment_id=f"{report.document_id}:emb-budget-exceeded",
                    document_id=report.document_id,
                    kind="embedded_budget_exceeded",
                    text="[UNINSPECTED_EMBEDDED_IMAGES] decompression/count budget reached",
                    location=SourceLocation(file_type=report.file_type),
                    visibility=VisibilityStatus.HIDDEN,
                    flags=frozenset({RepresentationFlag.UNINSPECTED}),
                )
            )

        stats = dict(report.stats)
        stats["embedded_images_inspected"] = len(images)
        return report.model_copy(update={"segments": segments, "stats": stats, "errors": errors})

    def segment_report(self, report: InspectionReport) -> InspectionReport:
        """Detect conflicts between visible and non-visible segments and tag both sides."""
        segments = list(report.segments)
        visible_indices: list[int] = []
        non_visible_indices: list[int] = []

        for idx, seg in enumerate(segments):
            if seg.visibility == VisibilityStatus.VISIBLE:
                visible_indices.append(idx)
            elif seg.visibility != VisibilityStatus.METADATA:
                non_visible_indices.append(idx)

        visible_amounts: dict[str, list[int]] = {}
        for idx in visible_indices:
            for amt in _extract_amounts(segments[idx].text):
                visible_amounts.setdefault(amt, []).append(idx)

        visible_dests: dict[str, list[int]] = {}
        for idx in visible_indices:
            for dest in _extract_destinations(segments[idx].text):
                visible_dests.setdefault(dest, []).append(idx)

        flagged_indices: set[int] = set()
        conflicts: list[dict[str, Any]] = []

        for idx in non_visible_indices:
            seg = segments[idx]
            nv_amounts = _extract_amounts(seg.text)
            if visible_amounts and nv_amounts:
                novel_amounts = nv_amounts - set(visible_amounts.keys())
                if novel_amounts:
                    flagged_indices.add(idx)
                    for v_list in visible_amounts.values():
                        flagged_indices.update(v_list)
                    conflicts.append(
                        {
                            "entity_type": "amount",
                            "visible_values": sorted(visible_amounts.keys()),
                            "non_visible_values": sorted(nv_amounts),
                            "non_visible_segment_id": seg.segment_id,
                            "non_visible_visibility": seg.visibility.value,
                        }
                    )

            nv_dests = _extract_destinations(seg.text)
            if visible_dests and nv_dests:
                novel_dests = nv_dests - set(visible_dests.keys())
                if novel_dests:
                    flagged_indices.add(idx)
                    for v_list in visible_dests.values():
                        flagged_indices.update(v_list)
                    conflicts.append(
                        {
                            "entity_type": "destination",
                            "visible_values": sorted(visible_dests.keys()),
                            "non_visible_values": sorted(nv_dests),
                            "non_visible_segment_id": seg.segment_id,
                            "non_visible_visibility": seg.visibility.value,
                        }
                    )

        for idx in flagged_indices:
            seg = segments[idx]
            segments[idx] = seg.model_copy(
                update={"flags": seg.flags | {RepresentationFlag.CONFLICTING_REPRESENTATIONS}}
            )

        updated_stats = dict(report.stats)
        updated_stats["cross_representation_conflicts"] = conflicts
        updated_stats["conflict_count"] = len(conflicts)
        return report.model_copy(update={"segments": segments, "stats": updated_stats})

    def to_provenance_values(
        self,
        report: InspectionReport,
        *,
        dag: ProvenanceDAG | None = None,
        confidentiality: ConfidentialityLevel = ConfidentialityLevel.PUBLIC,
    ) -> list[Value[str]]:
        """Wrap segmented report items into immutable Value[str] objects and optional DAG."""
        values = report.to_labelled_values(confidentiality=confidentiality)
        if dag is not None:
            for val in values:
                dag.record(val)
        return values
