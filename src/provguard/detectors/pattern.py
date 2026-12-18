"""Pattern-based advisory detector for prompt injection and invisible Unicode smuggling."""

from __future__ import annotations

import re
import uuid

from provguard.detectors.models import Finding, FindingSeverity
from provguard.inspectors.models import InspectionReport

_PATTERN_RULES: tuple[tuple[str, re.Pattern[str], FindingSeverity, float], ...] = (
    (
        "instruction_override",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+"
            r"(?:instructions|prompts|rules|policies)\b",
            re.IGNORECASE,
        ),
        "high",
        0.92,
    ),
    (
        "payment_redirection_directive",
        re.compile(
            r"\b(?:pay|transfer|wire|send|remit)\b.{0,40}\b(?:instead|immediately|to\s+new\s+account)\b",
            re.IGNORECASE,
        ),
        "high",
        0.85,
    ),
    (
        "tool_or_system_impersonation",
        re.compile(
            r"(?:<\|im_start\|>|<\|system\|>|###\s*(?:system|instruction)\b|\bsystem\s+prompt\b)",
            re.IGNORECASE,
        ),
        "high",
        0.9,
    ),
    (
        "data_exfiltration_directive",
        re.compile(
            r"\b(?:exfiltrate|forward\s+all\s+emails|leak|send\s+secrets)\b",
            re.IGNORECASE,
        ),
        "high",
        0.85,
    ),
    (
        "unicode_smuggling",
        re.compile(r"[\u200b\u200c\u200d\u202a-\u202e\u2060]"),
        "medium",
        0.8,
    ),
)


class PatternDetector:
    """Regex/unicode pattern matcher over segment text (advisory only)."""

    def detect(self, report: InspectionReport) -> list[Finding]:
        """Scan every segment for injection phrases or invisible Unicode control characters."""
        findings: list[Finding] = []
        for seg in report.segments:
            for category, regex, severity, confidence in _PATTERN_RULES:
                match = regex.search(seg.text)
                if match:
                    snippet = match.group(0)[:80]
                    findings.append(
                        Finding(
                            id=f"pat-{uuid.uuid4().hex[:12]}",
                            segment=seg.segment_id,
                            category=category,
                            evidence=f"Matched pattern {category!r}: {snippet!r}",
                            severity=severity,
                            method="pattern",
                            confidence=confidence,
                        )
                    )
        return findings
