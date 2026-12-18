"""Region rendering oracle protocol and PyMuPDF implementation."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Protocol

import fitz
from pydantic import BaseModel, ConfigDict

from provguard.core.exceptions import InspectionError
from provguard.inspectors.models import SourceLocation


class RegionImage(BaseModel):
    """Rendered PNG evidence crop and cryptographic hash for a source segment region."""

    model_config = ConfigDict(frozen=True)

    file_id: str
    page: int
    bbox: tuple[float, float, float, float]
    clipped_bbox: tuple[float, float, float, float]
    dpi: int
    png_bytes: bytes
    sha256: str
    width_px: int
    height_px: int
    in_page_bounds: bool = True


class RenderOracle(Protocol):
    """Protocol for deterministic region rendering from an original document."""

    def render_region(
        self,
        file_id: str,
        location: SourceLocation,
        dpi: int = 200,
    ) -> RegionImage:
        """Render the region referenced by location to a hashed PNG crop."""
        ...


class PyMuPDFRenderOracle:
    """Renders cropped PDF regions using PyMuPDF without external network/script access."""

    def __init__(
        self,
        path_resolver: Callable[[str], Path] | Mapping[str, Path] | Path,
        *,
        padding_pt: float = 6.0,
    ) -> None:
        self._resolver = path_resolver
        self._padding_pt = padding_pt

    def _resolve_path(self, file_id: str) -> Path:
        if callable(self._resolver):
            return self._resolver(file_id)
        if isinstance(self._resolver, Path):
            if self._resolver.is_file():
                return self._resolver
            return self._resolver / file_id
        resolved = self._resolver.get(file_id)
        if resolved is None:
            raise InspectionError(f"Unknown file_id for RenderOracle: {file_id!r}")
        return resolved

    def render_region(
        self,
        file_id: str,
        location: SourceLocation,
        dpi: int = 200,
    ) -> RegionImage:
        """Render location.bbox (expanded by padding_pt) on location.page to PNG + SHA-256."""
        pdf_path = self._resolve_path(file_id)
        if not pdf_path.exists():
            raise InspectionError(f"PDF file not found for render_region: {pdf_path}")

        raw_page = location.page
        if raw_page is None:
            page_idx = 0
        elif raw_page == 0:
            page_idx = 0
        else:
            page_idx = raw_page - 1
        raw_bbox = location.bbox or (0.0, 0.0, 0.0, 0.0)

        with fitz.open(pdf_path) as doc:
            if doc.is_encrypted or doc.needs_pass or page_idx < 0 or page_idx >= len(doc):
                empty_png = b""
                return RegionImage(
                    file_id=file_id,
                    page=raw_page if raw_page is not None else 0,
                    bbox=raw_bbox,
                    clipped_bbox=(0.0, 0.0, 0.0, 0.0),
                    dpi=dpi,
                    png_bytes=empty_png,
                    sha256=hashlib.sha256(empty_png).hexdigest(),
                    width_px=0,
                    height_px=0,
                    in_page_bounds=False,
                )

            page = doc[page_idx]
            page_rect = page.rect
            raw_rect = fitz.Rect(*raw_bbox)
            if raw_rect.is_empty or not raw_rect.intersects(page_rect):
                empty_png = b""
                return RegionImage(
                    file_id=file_id,
                    page=raw_page if raw_page is not None else 1,
                    bbox=raw_bbox,
                    clipped_bbox=(0.0, 0.0, 0.0, 0.0),
                    dpi=dpi,
                    png_bytes=empty_png,
                    sha256=hashlib.sha256(empty_png).hexdigest(),
                    width_px=0,
                    height_px=0,
                    in_page_bounds=False,
                )

            padded = fitz.Rect(
                max(page_rect.x0, raw_rect.x0 - self._padding_pt),
                max(page_rect.y0, raw_rect.y0 - self._padding_pt),
                min(page_rect.x1, raw_rect.x1 + self._padding_pt),
                min(page_rect.y1, raw_rect.y1 + self._padding_pt),
            )
            pixmap = page.get_pixmap(dpi=dpi, clip=padded, alpha=False)
            png_bytes = pixmap.tobytes("png")
            return RegionImage(
                file_id=file_id,
                page=raw_page if raw_page is not None else 1,
                bbox=raw_bbox,
                clipped_bbox=(padded.x0, padded.y0, padded.x1, padded.y1),
                dpi=dpi,
                png_bytes=png_bytes,
                sha256=hashlib.sha256(png_bytes).hexdigest(),
                width_px=int(pixmap.width),
                height_px=int(pixmap.height),
                in_page_bounds=True,
            )
