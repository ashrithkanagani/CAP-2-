"""Advisory detector schemas and protocol."""

from __future__ import annotations

from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from provguard.inspectors.models import InspectionReport

FindingSeverity = Literal["low", "medium", "high", "critical"]
DetectionMethod = Literal["pattern", "structural", "discrepancy", "llm_assisted"]


class Finding(BaseModel):
    """Advisory security finding produced by a detector. Never authorizes or blocks alone."""

    model_config = ConfigDict(frozen=True)

    id: str
    segment: str
    category: str
    evidence: str
    severity: FindingSeverity
    method: DetectionMethod
    confidence: float = Field(ge=0.0, le=1.0)


class DetectorProtocol(Protocol):
    """Interface implemented by all advisory detectors."""

    def detect(self, report: InspectionReport) -> list[Finding]:
        """Inspect segments and report advisory findings."""
        ...
