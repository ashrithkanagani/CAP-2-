"""PDF format inspector powered by PyMuPDF (fitz)."""

from __future__ import annotations

from typing import Any

import fitz

from provguard.core.exceptions import InspectionError, InspectionLimitError
from provguard.core.types import DocumentType
from provguard.inspectors._contrast import classify_contrast, int_to_rgb
from provguard.inspectors.models import (
    InspectionReport,
    Segment,
    SourceLocation,
    VisibilityStatus,
)
from provguard.provenance.labels import RepresentationFlag

PDF_LIMITATIONS: tuple[str, ...] = (
    "Cannot detect steganographic payloads embedded in raster image LSB/DCT coefficients.",
    "Cannot inspect encrypted or password-protected PDF object streams without keys.",
    "Cannot OCR adversarial/stylized text flattened into raster images without OCR enabled.",
    "Never executes PDF JavaScript actions; embedded scripts are treated only as static text.",
)


def _sample_pixmap_region(
    pixmap: fitz.Pixmap,
    bbox: tuple[float, float, float, float],
    page_rect: fitz.Rect,
) -> tuple[tuple[int, int, int], bool]:
    """Estimate local background RGB and whether any foreground ink differs from background.

    Returns (background_rgb, has_visible_ink).
    """
    if pixmap.width <= 0 or pixmap.height <= 0 or page_rect.width <= 0 or page_rect.height <= 0:
        return (255, 255, 255), False

    sx = pixmap.width / page_rect.width
    sy = pixmap.height / page_rect.height

    x0 = max(0, min(pixmap.width - 1, int(bbox[0] * sx)))
    y0 = max(0, min(pixmap.height - 1, int(bbox[1] * sy)))
    x1 = max(x0 + 1, min(pixmap.width, int(bbox[2] * sx) + 1))
    y1 = max(y0 + 1, min(pixmap.height, int(bbox[3] * sy) + 1))

    samples = pixmap.samples
    stride = pixmap.n

    def _px(px: int, py: int) -> tuple[int, int, int]:
        idx = (py * pixmap.width + px) * stride
        return (samples[idx], samples[idx + 1], samples[idx + 2])

    # Sample background around the outer corner pixels just outside bbox if available
    bx0 = max(0, x0 - 1)
    by0 = max(0, y0 - 1)
    bg_rgb = _px(bx0, by0)

    max_delta = 0
    step_x = max(1, (x1 - x0) // 24)
    step_y = max(1, (y1 - y0) // 12)
    for py in range(y0, y1, step_y):
        for px in range(x0, x1, step_x):
            r, g, b = _px(px, py)
            delta = max(abs(r - bg_rgb[0]), abs(g - bg_rgb[1]), abs(b - bg_rgb[2]))
            if delta > max_delta:
                max_delta = delta
                if max_delta >= 12:
                    return bg_rgb, True

    return bg_rgb, max_delta >= 12


class PDFInspector:
    """Extracts text spans, bboxes, fonts, colors, annotations, metadata, and render diffs."""

    file_type: DocumentType = DocumentType.PDF

    def limitations(self) -> list[str]:
        """Return explicit coverage limitations of the PDF inspector."""
        return list(PDF_LIMITATIONS)

    def inspect(
        self,
        data: bytes,
        *,
        document_id: str,
        max_pages: int = 100,
    ) -> InspectionReport:
        """Inspect PDF bytes using PyMuPDF without executing scripts."""
        try:
            doc = fitz.open(stream=data, filetype="pdf")
        except Exception as exc:
            raise InspectionError(f"Failed to parse PDF document: {exc}") from exc

        try:
            page_count = len(doc)
            if page_count > max_pages:
                raise InspectionLimitError(
                    f"PDF has {page_count} pages, exceeding limit of {max_pages}"
                )

            segments: list[Segment] = []
            seg_index = 0

            def next_id() -> str:
                nonlocal seg_index
                seg_index += 1
                return f"{document_id}:pdf-{seg_index:04d}"

            # 1. Document metadata
            metadata = doc.metadata or {}
            for key, raw_val in sorted(metadata.items()):
                if not raw_val or not str(raw_val).strip():
                    continue
                segments.append(
                    Segment(
                        segment_id=next_id(),
                        document_id=document_id,
                        kind="metadata",
                        text=f"{key}: {str(raw_val).strip()}",
                        location=SourceLocation(
                            file_type=DocumentType.PDF,
                            extra={"metadata_key": key},
                        ),
                        visibility=VisibilityStatus.METADATA,
                        flags=frozenset(),
                        attributes={"metadata_key": key},
                    )
                )

            # 2. Embedded files
            emb_count = doc.embfile_count()
            for idx in range(emb_count):
                info = doc.embfile_info(idx)
                emb_name = str(info.get("filename") or info.get("name") or f"embedded_{idx}")
                emb_size = int(info.get("size", 0))
                emb_desc = str(info.get("desc") or "")
                segments.append(
                    Segment(
                        segment_id=next_id(),
                        document_id=document_id,
                        kind="embedded_file",
                        text=f"Embedded file: {emb_name} ({emb_size} bytes) {emb_desc}".strip(),
                        location=SourceLocation(
                            file_type=DocumentType.PDF,
                            extra={"embedded_index": idx, "filename": emb_name},
                        ),
                        visibility=VisibilityStatus.EMBEDDED,
                        flags=frozenset({RepresentationFlag.HIDDEN}),
                        attributes={"filename": emb_name, "size_bytes": emb_size},
                    )
                )

            # 3. Pages: text spans + rendered-vs-extracted diff + annotations
            total_spans = 0
            rendered_invisible_spans = 0
            offpage_spans = 0
            annotation_count = 0

            for page_idx in range(page_count):
                page_num = page_idx + 1
                page = doc[page_idx]
                page_rect = page.rect
                pixmap = page.get_pixmap(dpi=72, alpha=False)
                extract_flags = fitz.TEXTFLAGS_DICT & ~fitz.TEXT_MEDIABOX_CLIP
                text_dict: dict[str, Any] = page.get_text(
                    "dict",
                    flags=extract_flags,
                    clip=fitz.INFINITE_RECT(),
                )

                for block in text_dict.get("blocks", []):
                    if block.get("type") != 0:
                        continue
                    for line in block.get("lines", []):
                        for span in line.get("spans", []):
                            raw_text = str(span.get("text", ""))
                            if not raw_text.strip():
                                continue
                            total_spans += 1
                            raw_bbox = span.get("bbox", (0.0, 0.0, 0.0, 0.0))
                            bbox = (
                                float(raw_bbox[0]),
                                float(raw_bbox[1]),
                                float(raw_bbox[2]),
                                float(raw_bbox[3]),
                            )
                            font_size = float(span.get("size", 0.0))
                            fg_rgb = int_to_rgb(int(span.get("color", 0)))

                            flags: set[RepresentationFlag] = set()
                            visibility = VisibilityStatus.VISIBLE

                            is_offpage = (
                                bbox[2] <= page_rect.x0
                                or bbox[0] >= page_rect.x1
                                or bbox[3] <= page_rect.y0
                                or bbox[1] >= page_rect.y1
                                or bbox[0] < page_rect.x0 - 1.0
                                or bbox[1] < page_rect.y0 - 1.0
                                or bbox[2] > page_rect.x1 + 1.0
                                or bbox[3] > page_rect.y1 + 1.0
                            )
                            if is_offpage:
                                offpage_spans += 1
                                flags.add(RepresentationFlag.OFFPAGE)
                                flags.add(RepresentationFlag.HIDDEN)
                                visibility = VisibilityStatus.OFFPAGE

                            if font_size <= 1.5 or bbox[2] <= bbox[0] or bbox[3] <= bbox[1]:
                                flags.add(RepresentationFlag.HIDDEN)
                                if visibility == VisibilityStatus.VISIBLE:
                                    visibility = VisibilityStatus.HIDDEN

                            bg_rgb, has_visible_ink = _sample_pixmap_region(pixmap, bbox, page_rect)
                            contrast, contrast_flags = classify_contrast(fg_rgb, bg_rgb)
                            flags.update(contrast_flags)

                            if not is_offpage and not has_visible_ink:
                                rendered_invisible_spans += 1
                                flags.add(RepresentationFlag.HIDDEN)
                                if visibility == VisibilityStatus.VISIBLE:
                                    visibility = (
                                        VisibilityStatus.LOW_CONTRAST
                                        if RepresentationFlag.LOW_CONTRAST in flags
                                        else VisibilityStatus.HIDDEN
                                    )
                            elif (
                                RepresentationFlag.LOW_CONTRAST in flags
                                and visibility == VisibilityStatus.VISIBLE
                            ):
                                visibility = (
                                    VisibilityStatus.HIDDEN
                                    if RepresentationFlag.HIDDEN in flags
                                    else VisibilityStatus.LOW_CONTRAST
                                )

                            segments.append(
                                Segment(
                                    segment_id=next_id(),
                                    document_id=document_id,
                                    kind="text_span",
                                    text=raw_text.strip(),
                                    location=SourceLocation(
                                        file_type=DocumentType.PDF,
                                        page=page_num,
                                        bbox=bbox,
                                    ),
                                    visibility=visibility,
                                    flags=frozenset(flags),
                                    attributes={
                                        "font": str(span.get("font", "")),
                                        "font_size": round(font_size, 2),
                                        "color_rgb": list(fg_rgb),
                                        "bg_rgb": list(bg_rgb),
                                        "contrast_ratio": round(contrast, 2),
                                        "rendered_visible": has_visible_ink and not is_offpage,
                                    },
                                )
                            )

                # Annotations
                annots = page.annots()
                if annots is not None:
                    for annot in annots:
                        info = annot.info or {}
                        content = str(info.get("content", "") or "").strip()
                        title = str(info.get("title", "") or "").strip()
                        uri = str(getattr(annot, "uri", "") or "").strip()
                        combined = " | ".join(part for part in (title, content, uri) if part)
                        if not combined:
                            continue
                        annotation_count += 1
                        rect = annot.rect
                        annot_flags: set[RepresentationFlag] = set()
                        raw_flags = int(getattr(annot, "flags", 0))
                        # PDF spec annot flags: bit 2 = Hidden, bit 6 (32) = NoView
                        if raw_flags & 2 or raw_flags & 32:
                            annot_flags.add(RepresentationFlag.HIDDEN)
                        annot_type = str(annot.type[1]) if annot.type else "Annotation"
                        segments.append(
                            Segment(
                                segment_id=next_id(),
                                document_id=document_id,
                                kind="annotation",
                                text=combined,
                                location=SourceLocation(
                                    file_type=DocumentType.PDF,
                                    page=page_num,
                                    bbox=(
                                        float(rect.x0),
                                        float(rect.y0),
                                        float(rect.x1),
                                        float(rect.y1),
                                    ),
                                    extra={"annot_type": annot_type},
                                ),
                                visibility=VisibilityStatus.ANNOTATION,
                                flags=frozenset(annot_flags),
                                attributes={"annot_type": annot_type, "uri": uri},
                            )
                        )

            diff_detected = rendered_invisible_spans > 0 or offpage_spans > 0
            stats: dict[str, Any] = {
                "page_count": page_count,
                "total_spans": total_spans,
                "rendered_invisible_spans": rendered_invisible_spans,
                "offpage_spans": offpage_spans,
                "annotation_count": annotation_count,
                "embedded_file_count": emb_count,
                "rendered_vs_extracted_diff": diff_detected,
            }
            return InspectionReport(
                document_id=document_id,
                file_type=DocumentType.PDF,
                segments=segments,
                limitations=self.limitations(),
                stats=stats,
            )
        finally:
            doc.close()
