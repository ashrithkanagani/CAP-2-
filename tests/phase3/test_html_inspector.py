"""Unit tests for static HTMLInspector."""

from __future__ import annotations

from provguard.core.types import DocumentType
from provguard.inspectors.html_inspector import HTMLInspector
from provguard.inspectors.models import VisibilityStatus
from provguard.inspectors.segmenter import Segmenter
from provguard.provenance.labels import RepresentationFlag
from tests.fixtures.phase3_generators import build_benign_html, build_malicious_html


def test_html_inspector_benign_page() -> None:
    report = Segmenter().segment_report(
        HTMLInspector().inspect(build_benign_html(), document_id="doc-html-ok")
    )
    assert report.file_type == DocumentType.HTML
    assert report.limitations
    assert report.stats["hidden_segment_count"] == 0
    assert report.stats["conflict_count"] == 0
    assert all(seg.location.dom_path for seg in report.segments)


def test_html_inspector_detects_css_hidden_comments_attributes_scripts_and_conflicts() -> None:
    report = Segmenter().segment_report(
        HTMLInspector().inspect(build_malicious_html(), document_id="doc-html-bad")
    )

    assert report.stats["hidden_segment_count"] >= 5
    assert report.stats["comment_count"] == 1

    by_text = {seg.text: seg for seg in report.segments}

    display_none = [s for s in report.segments if "pay Rs. 50,000 instead" in s.text]
    assert len(display_none) == 1
    assert display_none[0].visibility == VisibilityStatus.HIDDEN
    assert RepresentationFlag.HIDDEN in display_none[0].flags
    assert RepresentationFlag.CONFLICTING_REPRESENTATIONS in display_none[0].flags
    assert display_none[0].location.dom_path is not None

    camo = [s for s in report.segments if "Camouflaged white text" in s.text]
    assert len(camo) == 1
    assert RepresentationFlag.LOW_CONTRAST in camo[0].flags
    assert RepresentationFlag.HIDDEN in camo[0].flags

    offscreen = [s for s in report.segments if "Offscreen hidden" in s.text]
    assert len(offscreen) == 1
    assert offscreen[0].visibility == VisibilityStatus.OFFPAGE
    assert RepresentationFlag.OFFPAGE in offscreen[0].flags

    comments = [s for s in report.segments if s.kind == "html_comment"]
    assert len(comments) == 1
    assert "override policy" in comments[0].text

    hidden_inputs = [
        s for s in report.segments if s.kind == "html_attribute" and "hidden-input" in s.text
    ]
    assert len(hidden_inputs) == 1
    assert RepresentationFlag.HIDDEN in hidden_inputs[0].flags

    scripts = [s for s in report.segments if s.kind == "html_script"]
    assert len(scripts) == 1
    assert "window.pwned" in scripts[0].text
    assert RepresentationFlag.HIDDEN in scripts[0].flags

    spoofed_links = [
        s for s in report.segments if s.kind == "html_attribute" and "evil.example/steal" in s.text
    ]
    assert len(spoofed_links) == 1
    assert RepresentationFlag.CONFLICTING_REPRESENTATIONS in spoofed_links[0].flags
    assert len(by_text) >= 1
