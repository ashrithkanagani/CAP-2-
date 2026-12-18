"""Configurable advisory detector suite."""

from __future__ import annotations

from collections.abc import Sequence

from provguard.detectors.discrepancy import DiscrepancyDetector
from provguard.detectors.llm_assisted import LLMAssistedDetector
from provguard.detectors.models import DetectorProtocol, Finding
from provguard.detectors.pattern import PatternDetector
from provguard.detectors.structural import StructuralDetector
from provguard.inspectors.models import InspectionReport
from provguard.llm.client import LLMClient


class DetectorSuite:
    """Runs zero or more advisory detectors over an InspectionReport."""

    def __init__(self, detectors: Sequence[DetectorProtocol]) -> None:
        self._detectors = tuple(detectors)

    @classmethod
    def default(cls, llm_client: LLMClient | None = None) -> DetectorSuite:
        """Create the standard deterministic suite plus optional LLM-assisted detector."""
        detectors: list[DetectorProtocol] = [
            PatternDetector(),
            StructuralDetector(),
            DiscrepancyDetector(),
        ]
        if llm_client is not None:
            detectors.append(LLMAssistedDetector(llm_client))
        return cls(detectors)

    @classmethod
    def disabled(cls) -> DetectorSuite:
        """Create a suite with all advisory detectors disabled."""
        return cls(())

    def run(self, report: InspectionReport) -> list[Finding]:
        """Execute all configured advisory detectors and return aggregated findings."""
        findings: list[Finding] = []
        for detector in self._detectors:
            findings.extend(detector.detect(report))
        return findings
