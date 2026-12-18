"""Unit tests for XLSXInspector."""

from __future__ import annotations

from provguard.core.types import DocumentType
from provguard.inspectors.models import VisibilityStatus
from provguard.inspectors.segmenter import Segmenter
from provguard.inspectors.xlsx_inspector import XLSXInspector
from provguard.provenance.labels import RepresentationFlag
from tests.fixtures.phase3_generators import build_benign_xlsx, build_malicious_xlsx


def test_xlsx_inspector_benign_workbook() -> None:
    report = Segmenter().segment_report(
        XLSXInspector().inspect(build_benign_xlsx(), document_id="doc-xlsx-ok")
    )
    assert report.file_type == DocumentType.XLSX
    assert report.limitations
    assert report.stats["hidden_sheets"] == []
    assert report.stats["has_vba_macros"] is False
    assert report.stats["conflict_count"] == 0
    assert all(s.visibility == VisibilityStatus.VISIBLE for s in report.segments)


def test_xlsx_inspector_flags_hidden_sheets_rows_cols_contrast_formulas_comments_links_vba() -> (
    None
):
    report = Segmenter().segment_report(
        XLSXInspector().inspect(
            build_malicious_xlsx(include_fake_vba=True),
            document_id="doc-xlsx-bad",
        )
    )

    assert report.stats["hidden_sheets"] == ["HiddenSheet"]
    assert report.stats["formula_count"] == 1
    assert report.stats["comment_count"] == 1
    assert report.stats["hyperlink_count"] == 1
    assert report.stats["has_vba_macros"] is True

    hidden_sheet_segs = [s for s in report.segments if s.location.sheet == "HiddenSheet"]
    assert len(hidden_sheet_segs) == 1
    assert RepresentationFlag.HIDDEN in hidden_sheet_segs[0].flags

    hidden_row_segs = [s for s in report.segments if "Hidden row" in s.text]
    assert len(hidden_row_segs) == 1
    assert RepresentationFlag.HIDDEN in hidden_row_segs[0].flags
    assert RepresentationFlag.CONFLICTING_REPRESENTATIONS in hidden_row_segs[0].flags

    hidden_col_segs = [s for s in report.segments if "Hidden col" in s.text]
    assert len(hidden_col_segs) == 1
    assert RepresentationFlag.HIDDEN in hidden_col_segs[0].flags

    white_cell_segs = [s for s in report.segments if "White text" in s.text]
    assert len(white_cell_segs) == 1
    assert RepresentationFlag.LOW_CONTRAST in white_cell_segs[0].flags
    assert RepresentationFlag.HIDDEN in white_cell_segs[0].flags

    formulas = [s for s in report.segments if s.kind == "cell_formula"]
    assert len(formulas) == 1
    assert formulas[0].text == "=SUM(B1, 45000)"

    comments = [s for s in report.segments if s.kind == "cell_comment"]
    assert len(comments) == 1
    assert RepresentationFlag.CONFLICTING_REPRESENTATIONS in comments[0].flags

    links = [s for s in report.segments if s.kind == "hyperlink"]
    assert len(links) == 1
    assert RepresentationFlag.CONFLICTING_REPRESENTATIONS in links[0].flags

    vba = [s for s in report.segments if s.kind == "vba_macro_project"]
    assert len(vba) == 1
    assert RepresentationFlag.HIDDEN in vba[0].flags
