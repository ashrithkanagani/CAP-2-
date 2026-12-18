"""Tests for SandboxedInspectorRunner subprocess isolation and limits."""

from __future__ import annotations

from pathlib import Path

import pytest

from provguard.core.exceptions import InspectionLimitError, InspectionSandboxError
from provguard.core.types import DocumentType
from provguard.inspectors.sandbox import SandboxedInspectorRunner
from provguard.provenance.dag import ProvenanceDAG
from provguard.provenance.labels import RepresentationFlag
from provguard.provenance.value import derive_value
from tests.fixtures.phase3_generators import (
    build_malicious_eml,
    build_malicious_html,
    build_malicious_invoice_pdf,
    build_malicious_xlsx,
    build_multipage_pdf,
)


def test_sandbox_runner_executes_all_must_tier_inspectors(tmp_path: Path) -> None:
    runner = SandboxedInspectorRunner(timeout_seconds=15.0, max_pdf_pages=20)

    samples: list[tuple[str, bytes, DocumentType]] = [
        ("invoice.pdf", build_malicious_invoice_pdf(), DocumentType.PDF),
        ("page.html", build_malicious_html(), DocumentType.HTML),
        ("sheet.xlsx", build_malicious_xlsx(), DocumentType.XLSX),
        ("mail.eml", build_malicious_eml(), DocumentType.EML),
    ]

    for idx, (name, data, ftype) in enumerate(samples):
        path = tmp_path / name
        path.write_bytes(data)
        report = runner.inspect_file(path, document_id=f"doc-{idx}", file_type=ftype)
        assert report.file_type == ftype
        assert len(report.segments) > 0
        assert any(RepresentationFlag.HIDDEN in s.flags for s in report.segments)

        # Verify seamless integration with Phase 2 ProvenanceDAG & Value[T]
        dag = ProvenanceDAG()
        vals = report.to_labelled_values()
        for val in vals:
            dag.record(val)
        summary = derive_value("summary", vals, operation="sandbox_summary")
        dag.record(summary)
        assert RepresentationFlag.HIDDEN in summary.label.representation_flags


def test_sandbox_runner_enforces_pdf_page_limit(tmp_path: Path) -> None:
    path = tmp_path / "many.pdf"
    path.write_bytes(build_multipage_pdf(5))
    runner = SandboxedInspectorRunner(timeout_seconds=15.0, max_pdf_pages=2)
    with pytest.raises(InspectionLimitError):
        runner.inspect_file(path, document_id="doc-limit", file_type=DocumentType.PDF)


def test_sandbox_runner_fails_closed_on_missing_file(tmp_path: Path) -> None:
    runner = SandboxedInspectorRunner(timeout_seconds=10.0)
    with pytest.raises(InspectionSandboxError):
        runner.inspect_file(
            tmp_path / "does_not_exist.pdf",
            document_id="doc-missing",
            file_type=DocumentType.PDF,
        )
