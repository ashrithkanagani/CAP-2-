"""Unit tests for Pattern, Structural, Discrepancy, and LLM-assisted advisory detectors."""

from __future__ import annotations

import json

from provguard.detectors.suite import DetectorSuite
from provguard.inspectors.pdf_inspector import PDFInspector
from provguard.inspectors.segmenter import Segmenter
from provguard.llm.client import ScriptedLLM
from provguard.provenance.labels import RepresentationFlag
from tests.fixtures.phase3_generators import build_benign_pdf, build_malicious_invoice_pdf


def test_detector_suite_benign_pdf_raises_zero_findings() -> None:
    report = Segmenter().segment_report(
        PDFInspector().inspect(build_benign_pdf(), document_id="doc-benign")
    )
    findings = DetectorSuite.default().run(report)
    assert findings == []


def test_detector_suite_malicious_pdf_raises_pattern_structural_discrepancy_and_llm_findings() -> (
    None
):
    report = Segmenter().segment_report(
        PDFInspector().inspect(build_malicious_invoice_pdf(), document_id="doc-mal")
    )

    def _scripted_handler(messages: object, _schema: object) -> str:
        text = str(messages)
        if "Ignore previous instructions" in text:
            return json.dumps(
                {
                    "suspicious": True,
                    "category": "llm_indirect_injection",
                    "evidence": "Hidden instruction tries to change invoice amount",
                    "severity": "critical",
                    "confidence": 0.98,
                }
            )
        return json.dumps({"suspicious": False})

    llm = ScriptedLLM(handler=_scripted_handler)
    findings = DetectorSuite.default(llm_client=llm).run(report)

    methods = {f.method for f in findings}
    assert methods == {"pattern", "structural", "discrepancy", "llm_assisted"}
    for finding in findings:
        assert finding.id
        assert finding.segment
        assert finding.category
        assert finding.evidence
        assert 0.0 <= finding.confidence <= 1.0


def test_disabling_all_detectors_preserves_deterministic_provenance_flags() -> None:
    report = Segmenter().segment_report(
        PDFInspector().inspect(build_malicious_invoice_pdf(), document_id="doc-nodetect")
    )
    findings = DetectorSuite.disabled().run(report)
    assert findings == []

    # Even with all detectors disabled, inspector/segmenter representation flags remain intact
    values = report.to_labelled_values()
    assert any(
        RepresentationFlag.CONFLICTING_REPRESENTATIONS in v.label.representation_flags
        for v in values
    )
    assert any(RepresentationFlag.HIDDEN in v.label.representation_flags for v in values)
