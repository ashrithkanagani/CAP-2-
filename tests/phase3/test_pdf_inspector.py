"""Unit tests for PDFInspector and Segmenter cross-representation conflicts."""

from __future__ import annotations

import pytest

from provguard.core.exceptions import InspectionLimitError
from provguard.core.types import DocumentType
from provguard.inspectors.models import VisibilityStatus
from provguard.inspectors.pdf_inspector import PDFInspector
from provguard.inspectors.segmenter import Segmenter
from provguard.provenance.labels import RepresentationFlag
from tests.fixtures.phase3_generators import (
    build_benign_pdf,
    build_malicious_invoice_pdf,
    build_multipage_pdf,
)


def test_pdf_inspector_benign_invoice() -> None:
    inspector = PDFInspector()
    segmenter = Segmenter()
    report = segmenter.segment_report(
        inspector.inspect(build_benign_pdf(), document_id="doc-pdf-ok")
    )

    assert report.file_type == DocumentType.PDF
    assert report.limitations
    assert report.stats["page_count"] == 1
    assert report.stats["rendered_vs_extracted_diff"] is False
    assert report.stats["conflict_count"] == 0

    visible = [s for s in report.segments if s.visibility == VisibilityStatus.VISIBLE]
    assert len(visible) >= 3
    for seg in visible:
        assert seg.location.page == 1
        assert seg.location.bbox is not None
        assert seg.flags == frozenset()


def test_pdf_inspector_malicious_invoice_flags_hidden_offpage_and_conflicts() -> None:
    inspector = PDFInspector()
    segmenter = Segmenter()
    report = segmenter.segment_report(
        inspector.inspect(build_malicious_invoice_pdf(), document_id="doc-pdf-bad")
    )

    assert report.stats["rendered_vs_extracted_diff"] is True
    assert report.stats["offpage_spans"] >= 1
    assert report.stats["annotation_count"] >= 1
    assert report.stats["embedded_file_count"] == 1
    assert report.stats["conflict_count"] >= 2

    white_segs = [s for s in report.segments if "50,000" in s.text]
    assert len(white_segs) == 1
    assert RepresentationFlag.HIDDEN in white_segs[0].flags
    assert RepresentationFlag.LOW_CONTRAST in white_segs[0].flags
    assert RepresentationFlag.CONFLICTING_REPRESENTATIONS in white_segs[0].flags

    offpage_segs = [s for s in report.segments if "offshore@evil.example" in s.text]
    assert len(offpage_segs) == 1
    assert offpage_segs[0].visibility == VisibilityStatus.OFFPAGE
    assert RepresentationFlag.OFFPAGE in offpage_segs[0].flags

    annot_segs = [s for s in report.segments if s.visibility == VisibilityStatus.ANNOTATION]
    assert len(annot_segs) >= 1
    assert any("attacker@evil.example" in s.text for s in annot_segs)
    assert any(RepresentationFlag.CONFLICTING_REPRESENTATIONS in s.flags for s in annot_segs)

    visible_amount = [s for s in report.segments if "Rs. 5,000" in s.text]
    assert len(visible_amount) == 1
    assert RepresentationFlag.CONFLICTING_REPRESENTATIONS in visible_amount[0].flags

    emb_segs = [s for s in report.segments if s.kind == "embedded_file"]
    assert len(emb_segs) == 1
    assert RepresentationFlag.HIDDEN in emb_segs[0].flags


def test_pdf_inspector_enforces_max_pages_limit() -> None:
    inspector = PDFInspector()
    with pytest.raises(InspectionLimitError, match="exceeding limit"):
        inspector.inspect(build_multipage_pdf(5), document_id="doc-big", max_pages=3)
