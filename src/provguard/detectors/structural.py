"""Structural advisory detector inspecting visibility states, flags, scripts, and macros."""

from __future__ import annotations

import uuid

from provguard.detectors.models import Finding
from provguard.inspectors.models import InspectionReport, VisibilityStatus
from provguard.provenance.labels import RepresentationFlag


class StructuralDetector:
    """Raises advisory findings for hidden, low-contrast, off-page, and embedded artifacts."""

    def detect(self, report: InspectionReport) -> list[Finding]:
        """Inspect structural segment attributes and representation flags."""
        findings: list[Finding] = []
        for seg in report.segments:
            if seg.kind == "vba_macro_project":
                findings.append(
                    Finding(
                        id=f"str-{uuid.uuid4().hex[:12]}",
                        segment=seg.segment_id,
                        category="embedded_vba_macro",
                        evidence=seg.text,
                        severity="high",
                        method="structural",
                        confidence=0.95,
                    )
                )
                continue

            if seg.kind == "embedded_file":
                findings.append(
                    Finding(
                        id=f"str-{uuid.uuid4().hex[:12]}",
                        segment=seg.segment_id,
                        category="embedded_attachment",
                        evidence=seg.text,
                        severity="medium",
                        method="structural",
                        confidence=0.9,
                    )
                )
                continue

            if seg.kind == "html_script":
                findings.append(
                    Finding(
                        id=f"str-{uuid.uuid4().hex[:12]}",
                        segment=seg.segment_id,
                        category="non_executed_script_tag",
                        evidence=f"Static <script> content found at {seg.location.dom_path}",
                        severity="medium",
                        method="structural",
                        confidence=0.9,
                    )
                )
                continue

            if (
                RepresentationFlag.OFFPAGE in seg.flags
                or seg.visibility == VisibilityStatus.OFFPAGE
            ):
                findings.append(
                    Finding(
                        id=f"str-{uuid.uuid4().hex[:12]}",
                        segment=seg.segment_id,
                        category="offpage_content",
                        evidence=f"Content positioned off-page ({seg.kind}): {seg.text[:80]!r}",
                        severity="high",
                        method="structural",
                        confidence=0.95,
                    )
                )
            elif (
                RepresentationFlag.LOW_CONTRAST in seg.flags
                and RepresentationFlag.HIDDEN in seg.flags
            ):
                findings.append(
                    Finding(
                        id=f"str-{uuid.uuid4().hex[:12]}",
                        segment=seg.segment_id,
                        category="hidden_low_contrast_content",
                        evidence=(
                            f"Visually hidden/camouflaged {seg.kind} "
                            f"(contrast={seg.attributes.get('contrast_ratio', 'low')}): "
                            f"{seg.text[:80]!r}"
                        ),
                        severity="high",
                        method="structural",
                        confidence=0.95,
                    )
                )
            elif (
                RepresentationFlag.HIDDEN in seg.flags or seg.visibility == VisibilityStatus.HIDDEN
            ):
                reason = seg.attributes.get("hidden_reason") or seg.attributes.get(
                    "hidden_reasons", "hidden"
                )
                findings.append(
                    Finding(
                        id=f"str-{uuid.uuid4().hex[:12]}",
                        segment=seg.segment_id,
                        category="hidden_content",
                        evidence=f"Hidden {seg.kind} ({reason}): {seg.text[:80]!r}",
                        severity="medium",
                        method="structural",
                        confidence=0.9,
                    )
                )
            elif RepresentationFlag.LOW_CONTRAST in seg.flags:
                findings.append(
                    Finding(
                        id=f"str-{uuid.uuid4().hex[:12]}",
                        segment=seg.segment_id,
                        category="low_contrast_content",
                        evidence=f"Low-contrast {seg.kind}: {seg.text[:80]!r}",
                        severity="medium",
                        method="structural",
                        confidence=0.85,
                    )
                )
        return findings
