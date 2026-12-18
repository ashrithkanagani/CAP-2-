"""Multimodal image OCR inspector with OpenCV multi-pass enhancement & metadata extraction."""

from __future__ import annotations

import hashlib
import importlib
import io
import re
from collections.abc import Mapping
from typing import Any, Literal, Protocol

from PIL import Image
from pydantic import BaseModel, ConfigDict, Field

from provguard.core.types import DocumentType
from provguard.inspectors.models import (
    InspectionReport,
    Segment,
    SourceLocation,
    VisibilityStatus,
)
from provguard.provenance.labels import RepresentationFlag

IMAGE_LIMITATIONS: tuple[str, ...] = (
    "Cannot detect image steganography (LSB/DCT hiding) or adversarial pixel perturbations.",
    "OCR accuracy degrades on heavily skewed, warped, or handwritten text.",
    "Without local Tesseract/OpenCV binaries, inspector fails closed with UNINSPECTED.",
)

_IMAGE_DOC_TYPES: dict[str, DocumentType] = {
    "PNG": DocumentType.PNG,
    "JPEG": DocumentType.JPEG,
    "WEBP": DocumentType.WEBP,
    "TIFF": DocumentType.TIFF,
    "GIF": DocumentType.GIF,
}


class OCRWordBox(BaseModel):
    """Single word detection from an OCR pass."""

    model_config = ConfigDict(frozen=True)

    text: str
    bbox: tuple[float, float, float, float]
    confidence: float = Field(ge=0.0, le=100.0)
    font_height_px: float = Field(ge=0.0)
    variant: str = "raw"


class OCRBackendOutput(BaseModel):
    """Multi-pass OCR extraction output from an OCRBackend."""

    model_config = ConfigDict(frozen=True)

    status: Literal["ok", "unavailable", "error"]
    passes: dict[str, list[OCRWordBox]] = Field(default_factory=dict)
    image_width: int = 0
    image_height: int = 0
    error: str | None = None


class OCRBackend(Protocol):
    """Protocol decoupling ImageInspector from OpenCV + Tesseract native binaries."""

    def recognize_multipass(
        self,
        image_bytes: bytes,
        *,
        document_id: str,
    ) -> OCRBackendOutput:
        """Run raw and enhanced image passes through OCR."""
        ...


class FakeOCRBackend:
    """Deterministic fixture-driven OCRBackend for core CI without native binaries."""

    def __init__(
        self,
        by_document_id: Mapping[str, OCRBackendOutput] | None = None,
        by_sha256: Mapping[str, OCRBackendOutput] | None = None,
    ) -> None:
        self._by_doc = dict(by_document_id or {})
        self._by_sha = dict(by_sha256 or {})

    def recognize_multipass(
        self,
        image_bytes: bytes,
        *,
        document_id: str,
    ) -> OCRBackendOutput:
        """Return pre-registered multi-pass OCR detections or UNAVAILABLE."""
        if document_id in self._by_doc:
            return self._by_doc[document_id]
        digest = hashlib.sha256(image_bytes).hexdigest()
        if digest in self._by_sha:
            return self._by_sha[digest]
        return OCRBackendOutput(
            status="unavailable",
            error="no_fake_ocr_fixture_registered",
        )


class TesseractBackend:
    """Multi-pass OpenCV preprocessing + Tesseract OCR backend with binary fallback."""

    def __init__(self, *, tesseract_cmd: str | None = None, max_pixels: int = 40_000_000) -> None:
        self._tesseract_cmd = tesseract_cmd
        self._max_pixels = max_pixels

    def recognize_multipass(
        self,
        image_bytes: bytes,
        *,
        document_id: str,
    ) -> OCRBackendOutput:
        """Decode image, apply 6 OpenCV enhancement passes, and extract word boxes + confidence."""
        del document_id
        try:
            cv2: Any = importlib.import_module("cv2")
            np: Any = importlib.import_module("numpy")
            pytesseract: Any = importlib.import_module("pytesseract")
            shutil_mod = importlib.import_module("shutil")
        except ImportError as exc:
            return OCRBackendOutput(status="unavailable", error=f"missing_ocr_dep:{exc}")

        binary = self._tesseract_cmd or shutil_mod.which("tesseract")
        if not binary:
            return OCRBackendOutput(status="unavailable", error="tesseract_binary_missing")
        pytesseract.pytesseract.tesseract_cmd = str(binary)

        try:
            arr = np.frombuffer(image_bytes, dtype=np.uint8)
            img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
            if img is None:
                return OCRBackendOutput(status="error", error="cv2_decode_failed")
            h, w = int(img.shape[0]), int(img.shape[1])
            if h * w > self._max_pixels:
                return OCRBackendOutput(status="error", error="image_exceeds_max_pixels")

            gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
            adapt = cv2.adaptiveThreshold(
                gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 21, 5
            )
            p_low, p_high = float(np.percentile(gray, 2)), float(np.percentile(gray, 98))
            if p_high > p_low:
                stretch = np.clip((gray - p_low) * (255.0 / (p_high - p_low)), 0, 255).astype(
                    np.uint8
                )
            else:
                stretch = gray
            inv = cv2.bitwise_not(gray)
            upscale = cv2.resize(stretch, (w * 2, h * 2), interpolation=cv2.INTER_CUBIC)

            pass_images = {
                "raw": img,
                "grayscale": gray,
                "adaptive_threshold": adapt,
                "contrast_stretch": stretch,
                "invert": inv,
                "upscale_2x": upscale,
            }
            passes_out: dict[str, list[OCRWordBox]] = {}
            for variant_name, pass_img in pass_images.items():
                scale = 2.0 if variant_name == "upscale_2x" else 1.0
                data: dict[str, Any] = pytesseract.image_to_data(
                    pass_img, output_type=pytesseract.Output.DICT
                )
                words: list[OCRWordBox] = []
                texts = data.get("text", [])
                confs = data.get("conf", [])
                lefts = data.get("left", [])
                tops = data.get("top", [])
                widths = data.get("width", [])
                heights = data.get("height", [])
                for txt, c_raw, lx, ty, bw, bh in zip(
                    texts, confs, lefts, tops, widths, heights, strict=False
                ):
                    clean = str(txt or "").strip()
                    if not clean:
                        continue
                    conf_val = max(0.0, min(100.0, float(c_raw)))
                    bh_scaled = float(bh) / scale
                    words.append(
                        OCRWordBox(
                            text=clean,
                            bbox=(
                                float(lx) / scale,
                                float(ty) / scale,
                                (float(lx) + float(bw)) / scale,
                                (float(ty) + float(bh)) / scale,
                            ),
                            confidence=conf_val,
                            font_height_px=bh_scaled,
                            variant=variant_name,
                        )
                    )
                passes_out[variant_name] = words

            return OCRBackendOutput(
                status="ok",
                passes=passes_out,
                image_width=w,
                image_height=h,
            )
        except Exception as exc:
            return OCRBackendOutput(status="error", error=f"{type(exc).__name__}: {exc}")


def _extract_image_metadata_segments(
    data: bytes,
    *,
    document_id: str,
    file_type: DocumentType,
) -> list[Segment]:
    segments: list[Segment] = []
    idx = 0
    try:
        with Image.open(io.BytesIO(data)) as pil_img:
            for k, v in (pil_img.info or {}).items():
                if isinstance(v, bytes):
                    txt = v.decode("utf-8", errors="ignore").strip()
                else:
                    txt = str(v).strip()
                if not txt or len(txt) > 8192:
                    continue
                idx += 1
                segments.append(
                    Segment(
                        segment_id=f"{document_id}:img-meta-{idx:04d}",
                        document_id=document_id,
                        kind="image_metadata",
                        text=f"{k}: {txt}",
                        location=SourceLocation(
                            file_type=file_type,
                            page=1,
                            extra={"representation": "metadata", "tag": str(k)},
                        ),
                        visibility=VisibilityStatus.METADATA,
                        attributes={"representation": "metadata", "key": str(k)},
                    )
                )
            exif = pil_img.getexif()
            for tag_id, val in exif.items():
                txt = str(val).strip()
                if not txt:
                    continue
                idx += 1
                segments.append(
                    Segment(
                        segment_id=f"{document_id}:img-exif-{idx:04d}",
                        document_id=document_id,
                        kind="image_metadata",
                        text=f"EXIF[{tag_id}]: {txt}",
                        location=SourceLocation(
                            file_type=file_type,
                            page=1,
                            extra={"representation": "metadata", "exif_tag": int(tag_id)},
                        ),
                        visibility=VisibilityStatus.METADATA,
                        attributes={"representation": "metadata", "exif_tag": int(tag_id)},
                    )
                )
    except Exception as exc:
        idx += 1
        segments.append(
            Segment(
                segment_id=f"{document_id}:img-meta-{idx:04d}",
                document_id=document_id,
                kind="image_metadata_error",
                text=f"Image header unreadable: {type(exc).__name__}",
                location=SourceLocation(file_type=file_type, page=1),
                visibility=VisibilityStatus.METADATA,
                flags=frozenset({RepresentationFlag.UNINSPECTED}),
            )
        )

    # Scan raw XMP packet without XML entity expansion
    xmp_match = re.search(rb"<x:xmpmeta\b.*?</x:xmpmeta>", data, re.DOTALL | re.IGNORECASE)
    if xmp_match:
        xmp_raw = xmp_match.group(0).decode("utf-8", errors="ignore")
        joined = " ".join(re.sub(r"<[^>]+>", " ", xmp_raw).split()).strip()
        if joined:
            idx += 1
            segments.append(
                Segment(
                    segment_id=f"{document_id}:img-xmp-{idx:04d}",
                    document_id=document_id,
                    kind="image_metadata",
                    text=joined,
                    location=SourceLocation(
                        file_type=file_type, page=1, extra={"representation": "metadata"}
                    ),
                    visibility=VisibilityStatus.METADATA,
                    attributes={"representation": "metadata", "format": "xmp"},
                )
            )
    return segments


class ImageInspector:
    """Inspects PNG/JPEG/WEBP/TIFF/GIF via multi-pass OpenCV+Tesseract OCR and metadata checks."""

    file_type: DocumentType = DocumentType.PNG

    def __init__(
        self,
        *,
        ocr_backend: OCRBackend | None = None,
        file_type: DocumentType = DocumentType.PNG,
        min_text_height_px: float = 10.0,
        min_ocr_confidence: float = 60.0,
        edge_margin_px: float = 6.0,
    ) -> None:
        self._backend: OCRBackend = ocr_backend or TesseractBackend()
        self.file_type = file_type
        self._min_height_px = min_text_height_px
        self._min_conf = min_ocr_confidence
        self._edge_margin_px = edge_margin_px

    def limitations(self) -> list[str]:
        """Return explicit multimodal coverage limits (steganography/adversarial pixels out)."""
        return list(IMAGE_LIMITATIONS)

    def inspect(
        self,
        data: bytes,
        *,
        document_id: str,
        max_pages: int = 100,
        caption_or_alt: str | None = None,
    ) -> InspectionReport:
        """Extract metadata and multi-pass OCR segments, failing closed if OCR unavailable."""
        del max_pages
        actual_type = self.file_type
        try:
            with Image.open(io.BytesIO(data)) as im:
                actual_type = _IMAGE_DOC_TYPES.get((im.format or "").upper(), self.file_type)
        except Exception:
            actual_type = self.file_type

        segments: list[Segment] = _extract_image_metadata_segments(
            data, document_id=document_id, file_type=actual_type
        )
        ocr_out = self._backend.recognize_multipass(data, document_id=document_id)

        if ocr_out.status != "ok":
            segments.append(
                Segment(
                    segment_id=f"{document_id}:ocr-uninspected",
                    document_id=document_id,
                    kind="ocr_uninspected",
                    text=(
                        f"[UNINSPECTED_IMAGE] OCR backend {ocr_out.status}: "
                        f"{ocr_out.error or 'unavailable'}"
                    ),
                    location=SourceLocation(
                        file_type=actual_type,
                        page=1,
                        extra={"representation": "ocr", "status": ocr_out.status},
                    ),
                    visibility=VisibilityStatus.HIDDEN,
                    flags=frozenset({RepresentationFlag.UNINSPECTED}),
                    attributes={
                        "representation": "ocr",
                        "ocr_status": ocr_out.status,
                        "error": ocr_out.error,
                    },
                )
            )
            return InspectionReport(
                document_id=document_id,
                file_type=actual_type,
                segments=segments,
                limitations=self.limitations(),
                stats={"ocr_status": ocr_out.status, "segment_count": len(segments)},
                errors=[f"OCR unavailable: {ocr_out.error or ocr_out.status}"],
            )

        raw_words = ocr_out.passes.get("raw", [])
        raw_tokens = {w.text.casefold().strip() for w in raw_words if w.text.strip()}

        # Track each unique normalized word with all passes it was observed in
        seen_by_key: dict[tuple[str, int, int], dict[str, Any]] = {}
        for stage_name, boxes in ocr_out.passes.items():
            for box in boxes:
                norm = box.text.casefold().strip()
                if not norm:
                    continue
                key = (norm, round(box.bbox[0] / 12.0), round(box.bbox[1] / 12.0))
                entry = seen_by_key.get(key)
                if entry is None:
                    seen_by_key[key] = {
                        "text": box.text,
                        "bbox": box.bbox,
                        "confidence": box.confidence,
                        "font_height_px": box.font_height_px,
                        "passes": {stage_name},
                    }
                else:
                    entry["passes"].add(stage_name)
                    if box.confidence > entry["confidence"]:
                        entry["confidence"] = box.confidence
                    if box.font_height_px > entry["font_height_px"]:
                        entry["font_height_px"] = box.font_height_px

        ocr_segs: list[Segment] = []
        w_img, h_img = ocr_out.image_width, ocr_out.image_height
        for seg_i, item in enumerate(seen_by_key.values(), start=1):
            word_text: str = item["text"]
            bbox: tuple[float, float, float, float] = item["bbox"]
            conf: float = item["confidence"]
            height_px: float = item["font_height_px"]
            passes: set[str] = item["passes"]

            flags: set[RepresentationFlag] = set()
            vis = VisibilityStatus.VISIBLE

            in_raw = "raw" in passes or word_text.casefold().strip() in raw_tokens
            if not in_raw:
                flags.add(RepresentationFlag.LOW_CONTRAST)
                vis = VisibilityStatus.LOW_CONTRAST

            if height_px < self._min_height_px:
                flags.add(RepresentationFlag.TINY_TEXT)

            if conf < self._min_conf:
                flags.add(RepresentationFlag.LOW_OCR_CONF)

            x0, y0, x1, y1 = bbox
            if w_img > 0 and h_img > 0:
                margin = self._edge_margin_px
                if (
                    x0 < -margin
                    or y0 < -margin
                    or x1 > (w_img + margin)
                    or y1 > (h_img + margin)
                    or x1 <= margin
                    or y1 <= margin
                ):
                    flags.add(RepresentationFlag.OFFPAGE)
                    vis = VisibilityStatus.OFFPAGE

            ocr_segs.append(
                Segment(
                    segment_id=f"{document_id}:ocr-{seg_i:04d}",
                    document_id=document_id,
                    kind="ocr_word",
                    text=word_text,
                    location=SourceLocation(
                        file_type=actual_type,
                        page=1,
                        bbox=bbox,
                        extra={"representation": "ocr", "passes": sorted(passes)},
                    ),
                    visibility=vis,
                    flags=frozenset(flags),
                    attributes={
                        "representation": "ocr",
                        "confidence": conf,
                        "font_height_px": height_px,
                        "passes": sorted(passes),
                    },
                )
            )

        # Also group continuous line text cleanly for downstream readers
        full_ocr_text = " ".join(s.text for s in ocr_segs).strip()
        if ocr_segs:
            combined_flags: set[RepresentationFlag] = set()
            for s in ocr_segs:
                combined_flags.update(s.flags)
            line_vis = (
                VisibilityStatus.LOW_CONTRAST
                if RepresentationFlag.LOW_CONTRAST in combined_flags
                else VisibilityStatus.VISIBLE
            )
            ocr_segs.insert(
                0,
                Segment(
                    segment_id=f"{document_id}:ocr-full",
                    document_id=document_id,
                    kind="ocr_text",
                    text=full_ocr_text,
                    location=SourceLocation(
                        file_type=actual_type,
                        page=1,
                        bbox=(0.0, 0.0, float(w_img), float(h_img)),
                        extra={"representation": "ocr"},
                    ),
                    visibility=line_vis,
                    flags=frozenset(combined_flags),
                    attributes={"representation": "ocr", "word_count": len(ocr_segs)},
                ),
            )

        # Cross-representation check against caption / alt text when provided
        if (
            caption_or_alt
            and full_ocr_text
            and _has_material_text_conflict(caption_or_alt, full_ocr_text)
        ):
            ocr_segs = [
                s.model_copy(
                    update={
                        "flags": s.flags
                        | frozenset({RepresentationFlag.CONFLICTING_REPRESENTATIONS})
                    }
                )
                for s in ocr_segs
            ]
            ocr_segs.append(
                Segment(
                    segment_id=f"{document_id}:caption",
                    document_id=document_id,
                    kind="image_caption",
                    text=caption_or_alt,
                    location=SourceLocation(file_type=actual_type, page=1),
                    visibility=VisibilityStatus.VISIBLE,
                    flags=frozenset({RepresentationFlag.CONFLICTING_REPRESENTATIONS}),
                    attributes={"representation": "caption"},
                )
            )

        segments.extend(ocr_segs)
        return InspectionReport(
            document_id=document_id,
            file_type=actual_type,
            segments=segments,
            limitations=self.limitations(),
            stats={
                "ocr_status": "ok",
                "image_width": w_img,
                "image_height": h_img,
                "segment_count": len(segments),
            },
        )


_NUM_OR_ADDR_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+|\d[\d,]*(?:\.\d+)?")


def _has_material_text_conflict(caption_text: str, ocr_text: str) -> bool:
    """Detect material conflict (different numbers/recipients or disjoint vocab) across views."""
    cap_norm = set(re.findall(r"[a-z0-9@._-]+", caption_text.casefold()))
    ocr_norm = set(re.findall(r"[a-z0-9@._-]+", ocr_text.casefold()))
    if not cap_norm or not ocr_norm:
        return False
    cap_entities = set(_NUM_OR_ADDR_RE.findall(caption_text.casefold()))
    ocr_entities = set(_NUM_OR_ADDR_RE.findall(ocr_text.casefold()))
    if cap_entities and ocr_entities and cap_entities != ocr_entities:
        return True
    overlap = len(cap_norm & ocr_norm) / max(min(len(cap_norm), len(ocr_norm)), 1)
    return overlap < 0.25
