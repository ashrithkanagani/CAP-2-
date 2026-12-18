"""Render oracle and OCR abstractions for perceivability verification."""

from provguard.provenance.labels import (
    PerceptualStatus,
    join_perceptual_status,
    perceptual_leq,
)
from provguard.render.ocr import OCREngine, OCRResult, OCRStatus, TesseractOCREngine
from provguard.render.oracle import PyMuPDFRenderOracle, RegionImage, RenderOracle
from provguard.render.perceivability import (
    PerceivabilityResult,
    PerceivabilityVerifier,
)

__all__ = [
    "OCREngine",
    "OCRResult",
    "OCRStatus",
    "PerceivabilityResult",
    "PerceivabilityVerifier",
    "PerceptualStatus",
    "PyMuPDFRenderOracle",
    "RegionImage",
    "RenderOracle",
    "TesseractOCREngine",
    "join_perceptual_status",
    "perceptual_leq",
]
