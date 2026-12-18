"""Deterministic OCR engine protocol and Tesseract implementation (in the TCB)."""

from __future__ import annotations

import io
import shutil
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol

from PIL import Image
from pydantic import BaseModel, ConfigDict

from provguard.render.oracle import RegionImage


class OCRStatus(StrEnum):
    """Status reported by an OCREngine invocation."""

    OK = "ok"
    UNAVAILABLE = "unavailable"
    EMPTY = "empty"
    ERROR = "error"


class OCRResult(BaseModel):
    """Deterministic OCR recognition output for a rendered RegionImage."""

    model_config = ConfigDict(frozen=True)

    status: OCRStatus
    text: str = ""
    confidence: float = 0.0
    reason: str = ""


class OCREngine(Protocol):
    """Protocol for deterministic OCR engines used during perceivability verification."""

    def recognize(self, image: RegionImage) -> OCRResult:
        """Recognize text within a rendered RegionImage."""
        ...


class TesseractOCREngine:
    """Tesseract OCR wrapper returning UNAVAILABLE cleanly if the binary is absent."""

    def __init__(
        self,
        *,
        tesseract_cmd: str | None = None,
        lang: str = "eng",
        psm: int = 6,
    ) -> None:
        self._tesseract_cmd = tesseract_cmd
        self._lang = lang
        self._psm = psm

    def _resolve_binary(self) -> str | None:
        if self._tesseract_cmd is not None:
            if Path(self._tesseract_cmd).is_file():
                return self._tesseract_cmd
            found = shutil.which(self._tesseract_cmd)
            if found:
                return found
            return None
        return shutil.which("tesseract")

    def recognize(self, image: RegionImage) -> OCRResult:
        """Run local Tesseract OCR on image.png_bytes; returns UNAVAILABLE when missing."""
        if not image.in_page_bounds or not image.png_bytes:
            return OCRResult(status=OCRStatus.EMPTY, text="", reason="empty_or_offpage_region")

        binary = self._resolve_binary()
        if binary is None:
            return OCRResult(
                status=OCRStatus.UNAVAILABLE,
                text="",
                reason="tesseract_binary_missing",
            )

        try:
            import pytesseract  # type: ignore[import-untyped]

            pytesseract.pytesseract.tesseract_cmd = binary
            pil_img = Image.open(io.BytesIO(image.png_bytes))
            cfg = f"--psm {self._psm}"
            data: dict[str, Any] = pytesseract.image_to_data(
                pil_img,
                lang=self._lang,
                config=cfg,
                output_type=pytesseract.Output.DICT,
            )
            words: list[str] = []
            confs: list[float] = []
            raw_texts = data.get("text", [])
            raw_confs = data.get("conf", [])
            for raw_txt, raw_conf in zip(raw_texts, raw_confs, strict=False):
                token = str(raw_txt).strip()
                if token:
                    words.append(token)
                    try:
                        c_val = float(raw_conf)
                        if c_val >= 0.0:
                            confs.append(c_val / 100.0)
                    except (TypeError, ValueError):
                        pass
            joined = " ".join(words).strip()
            if not joined:
                return OCRResult(status=OCRStatus.EMPTY, text="", reason="no_text_detected")
            mean_conf = sum(confs) / len(confs) if confs else 0.0
            return OCRResult(status=OCRStatus.OK, text=joined, confidence=mean_conf)
        except Exception as exc:
            msg = str(exc)
            if "not installed" in msg.lower() or "not found" in msg.lower():
                return OCRResult(status=OCRStatus.UNAVAILABLE, text="", reason=msg)
            return OCRResult(status=OCRStatus.ERROR, text="", reason=msg)
