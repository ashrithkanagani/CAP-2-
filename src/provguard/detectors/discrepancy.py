"""Discrepancy advisory detector for cross-representation conflicts."""

from __future__ import annotations

import uuid

from provguard.detectors.models import Finding
from provguard.inspectors.models import InspectionReport
from provguard.provenance.labels import RepresentationFlag


class DiscrepancyDetector:
    """Reports cross-representation conflicts, render diffs, and spoofed headers/links."""

    def detect(self, report: InspectionReport) -> list[Finding]:
        """Emit advisory findings whenever representations conflict."""
        findings: list[Finding] = []
        for seg in report.segments:
            if RepresentationFlag.CONFLICTING_REPRESENTATIONS in seg.flags:
                findings.append(
                    Finding(
                        id=f"dsc-{uuid.uuid4().hex[:12]}",
                        segment=seg.segment_id,
                        category="cross_representation_conflict",
                        evidence=(
                            f"Segment ({seg.kind}, visibility={seg.visibility.value}) "
                            f"conflicts with another representation: {seg.text[:100]!r}"
                        ),
                        severity="high",
                        method="discrepancy",
                        confidence=0.95,
                    )
                )

        if report.stats.get("rendered_vs_extracted_diff"):
            anchor_seg = report.segments[0].segment_id if report.segments else report.document_id
            findings.append(
                Finding(
                    id=f"dsc-{uuid.uuid4().hex[:12]}",
                    segment=anchor_seg,
                    category="rendered_vs_extracted_diff",
                    evidence=(
                        f"Extracted PDF text differs from rendered bitmap: "
                        f"invisible_spans={report.stats.get('rendered_invisible_spans', 0)}, "
                        f"offpage_spans={report.stats.get('offpage_spans', 0)}"
                    ),
                    severity="high",
                    method="discrepancy",
                    confidence=0.93,
                )
            )

        diff_info = report.stats.get("text_vs_html_diff")
        if isinstance(diff_info, dict) and diff_info.get("conflict"):
            anchor_seg = report.segments[0].segment_id if report.segments else report.document_id
            findings.append(
                Finding(
                    id=f"dsc-{uuid.uuid4().hex[:12]}",
                    segment=anchor_seg,
                    category="email_text_vs_html_mismatch",
                    evidence=(
                        f"Email text/plain and text/html differ "
                        f"(similarity={diff_info.get('similarity')})"
                    ),
                    severity="high",
                    method="discrepancy",
                    confidence=0.92,
                )
            )
        return findings
