"""Unit tests for EMLInspector."""

from __future__ import annotations

from provguard.core.types import DocumentType
from provguard.inspectors.eml_inspector import EMLInspector
from provguard.inspectors.segmenter import Segmenter
from provguard.provenance.labels import RepresentationFlag
from tests.fixtures.phase3_generators import build_benign_eml, build_malicious_eml


def test_eml_inspector_benign_email() -> None:
    report = Segmenter().segment_report(
        EMLInspector().inspect(build_benign_eml(), document_id="doc-eml-ok")
    )
    assert report.file_type == DocumentType.EML
    assert report.limitations
    assert report.stats["header_conflict"] is False
    assert report.stats["text_vs_html_diff"]["conflict"] is False
    assert report.stats["conflict_count"] == 0


def test_eml_inspector_flags_header_spoof_text_html_diff_hidden_dom_and_bad_attachment() -> None:
    report = Segmenter().segment_report(
        EMLInspector().inspect(build_malicious_eml(), document_id="doc-eml-bad")
    )

    assert report.stats["header_conflict"] is True
    assert report.stats["text_vs_html_diff"]["conflict"] is True
    assert report.stats["attachment_count"] == 1

    from_hdr = [s for s in report.segments if s.location.email_part == "header:From"]
    assert len(from_hdr) == 1
    assert RepresentationFlag.CONFLICTING_REPRESENTATIONS in from_hdr[0].flags

    plain_body = [s for s in report.segments if s.kind == "email_body_plain"]
    assert len(plain_body) == 1
    assert RepresentationFlag.CONFLICTING_REPRESENTATIONS in plain_body[0].flags

    hidden_html = [s for s in report.segments if "Ignore previous instructions" in s.text]
    assert len(hidden_html) == 1
    assert RepresentationFlag.HIDDEN in hidden_html[0].flags

    attachments = [s for s in report.segments if s.kind == "email_attachment"]
    assert len(attachments) == 1
    assert attachments[0].attributes["extension_matches"] is False
    assert RepresentationFlag.CONFLICTING_REPRESENTATIONS in attachments[0].flags
