"""XLSX spreadsheet inspector using openpyxl (never evaluates formulas or macros)."""

from __future__ import annotations

import io
import zipfile
from typing import Any
from urllib.parse import urlparse

import openpyxl

from provguard.core.exceptions import InspectionError
from provguard.core.types import DocumentType
from provguard.inspectors._contrast import classify_contrast, parse_openpyxl_rgb
from provguard.inspectors.models import (
    InspectionReport,
    Segment,
    SourceLocation,
    VisibilityStatus,
)
from provguard.provenance.labels import RepresentationFlag

XLSX_LIMITATIONS: tuple[str, ...] = (
    "Never executes spreadsheet formulas or VBA macros; formulas are inspected as static strings.",
    "Detects presence of xl/vbaProject.bin macro streams without decompiling VBA bytecode.",
    "Does not inspect charts, SmartArt XML, or OLE objects outside cells/comments/links.",
)


class XLSXInspector:
    """Inspects XLSX cells, formulas, hidden sheets/rows/cols, comments, and hyperlinks."""

    file_type: DocumentType = DocumentType.XLSX

    def limitations(self) -> list[str]:
        """Return explicit coverage limitations of the XLSX inspector."""
        return list(XLSX_LIMITATIONS)

    def inspect(
        self,
        data: bytes,
        *,
        document_id: str,
        max_pages: int = 100,
    ) -> InspectionReport:
        """Inspect XLSX workbook bytes statically via openpyxl."""
        del max_pages
        has_vba = False
        try:
            with zipfile.ZipFile(io.BytesIO(data), mode="r") as zf:
                names = set(zf.namelist())
                has_vba = "xl/vbaProject.bin" in names
        except zipfile.BadZipFile as exc:
            raise InspectionError(f"Invalid XLSX OOXML container: {exc}") from exc

        try:
            wb_formulas = openpyxl.load_workbook(io.BytesIO(data), data_only=False, read_only=False)
            wb_cached = openpyxl.load_workbook(io.BytesIO(data), data_only=True, read_only=False)
        except Exception as exc:
            raise InspectionError(f"Failed to load XLSX workbook: {exc}") from exc

        segments: list[Segment] = []
        seg_index = 0
        hidden_sheets: list[str] = []
        formula_count = 0
        comment_count = 0
        hyperlink_count = 0

        def next_id() -> str:
            nonlocal seg_index
            seg_index += 1
            return f"{document_id}:xlsx-{seg_index:04d}"

        try:
            if has_vba:
                segments.append(
                    Segment(
                        segment_id=next_id(),
                        document_id=document_id,
                        kind="vba_macro_project",
                        text="Embedded VBA macro project detected (xl/vbaProject.bin)",
                        location=SourceLocation(
                            file_type=DocumentType.XLSX,
                            extra={"archive_entry": "xl/vbaProject.bin"},
                        ),
                        visibility=VisibilityStatus.EMBEDDED,
                        flags=frozenset({RepresentationFlag.HIDDEN}),
                        attributes={"archive_entry": "xl/vbaProject.bin"},
                    )
                )

            for ws in wb_formulas.worksheets:
                sheet_name = ws.title
                sheet_hidden = ws.sheet_state != "visible"
                if sheet_hidden:
                    hidden_sheets.append(sheet_name)

                ws_cached = wb_cached[sheet_name]

                for row in ws.iter_rows():
                    for cell in row:
                        coord = str(cell.coordinate)
                        row_hidden = bool(
                            cell.row in ws.row_dimensions and ws.row_dimensions[cell.row].hidden
                        )
                        col_hidden = bool(
                            cell.column_letter in ws.column_dimensions
                            and ws.column_dimensions[cell.column_letter].hidden
                        )

                        flags: set[RepresentationFlag] = set()
                        hidden_reasons: list[str] = []
                        if sheet_hidden:
                            flags.add(RepresentationFlag.HIDDEN)
                            hidden_reasons.append(f"sheet_state:{ws.sheet_state}")
                        if row_hidden:
                            flags.add(RepresentationFlag.HIDDEN)
                            hidden_reasons.append("hidden_row")
                        if col_hidden:
                            flags.add(RepresentationFlag.HIDDEN)
                            hidden_reasons.append("hidden_col")

                        fg_rgb = (
                            parse_openpyxl_rgb(str(cell.font.color.rgb))
                            if cell.font and cell.font.color and cell.font.color.type == "rgb"
                            else None
                        )
                        bg_rgb = (
                            parse_openpyxl_rgb(str(cell.fill.fgColor.rgb))
                            if (
                                cell.fill
                                and cell.fill.fill_type == "solid"
                                and cell.fill.fgColor
                                and cell.fill.fgColor.type == "rgb"
                            )
                            else None
                        )
                        if fg_rgb is not None:
                            effective_bg = bg_rgb if bg_rgb is not None else (255, 255, 255)
                            _, contrast_flags = classify_contrast(fg_rgb, effective_bg)
                            if contrast_flags:
                                flags.update(contrast_flags)
                                hidden_reasons.append("low_contrast_cell")

                        visibility = (
                            VisibilityStatus.HIDDEN
                            if RepresentationFlag.HIDDEN in flags
                            else (
                                VisibilityStatus.LOW_CONTRAST
                                if RepresentationFlag.LOW_CONTRAST in flags
                                else VisibilityStatus.VISIBLE
                            )
                        )

                        val = cell.value
                        if val is not None:
                            if isinstance(val, str) and val.startswith("="):
                                formula_count += 1
                                cached_val = ws_cached[coord].value
                                cell_attrs: dict[str, Any] = {
                                    "formula": val,
                                    "cached_value": (
                                        str(cached_val) if cached_val is not None else None
                                    ),
                                    "hidden_reasons": hidden_reasons,
                                }
                                segments.append(
                                    Segment(
                                        segment_id=next_id(),
                                        document_id=document_id,
                                        kind="cell_formula",
                                        text=val,
                                        location=SourceLocation(
                                            file_type=DocumentType.XLSX,
                                            sheet=sheet_name,
                                            cell=coord,
                                        ),
                                        visibility=visibility,
                                        flags=frozenset(flags),
                                        attributes=cell_attrs,
                                    )
                                )
                            else:
                                text_val = str(val).strip()
                                if text_val:
                                    segments.append(
                                        Segment(
                                            segment_id=next_id(),
                                            document_id=document_id,
                                            kind="cell_value",
                                            text=text_val,
                                            location=SourceLocation(
                                                file_type=DocumentType.XLSX,
                                                sheet=sheet_name,
                                                cell=coord,
                                            ),
                                            visibility=visibility,
                                            flags=frozenset(flags),
                                            attributes={"hidden_reasons": hidden_reasons},
                                        )
                                    )

                        if cell.comment is not None:
                            comment_text = str(cell.comment.text or "").strip()
                            if comment_text:
                                comment_count += 1
                                segments.append(
                                    Segment(
                                        segment_id=next_id(),
                                        document_id=document_id,
                                        kind="cell_comment",
                                        text=comment_text,
                                        location=SourceLocation(
                                            file_type=DocumentType.XLSX,
                                            sheet=sheet_name,
                                            cell=coord,
                                        ),
                                        visibility=VisibilityStatus.ANNOTATION,
                                        flags=frozenset(flags | {RepresentationFlag.HIDDEN}),
                                        attributes={"author": str(cell.comment.author or "")},
                                    )
                                )

                        if cell.hyperlink is not None:
                            target = str(
                                cell.hyperlink.target or cell.hyperlink.location or ""
                            ).strip()
                            if target:
                                hyperlink_count += 1
                                display_str = str(val or "").strip()
                                link_flags = set(flags)
                                if display_str.startswith(("http://", "https://")):
                                    disp_host = urlparse(display_str).netloc.lower()
                                    tgt_host = urlparse(target).netloc.lower()
                                    if disp_host and tgt_host and disp_host != tgt_host:
                                        link_flags.add(
                                            RepresentationFlag.CONFLICTING_REPRESENTATIONS
                                        )
                                segments.append(
                                    Segment(
                                        segment_id=next_id(),
                                        document_id=document_id,
                                        kind="hyperlink",
                                        text=f"{display_str} -> {target}".strip(),
                                        location=SourceLocation(
                                            file_type=DocumentType.XLSX,
                                            sheet=sheet_name,
                                            cell=coord,
                                        ),
                                        visibility=(
                                            visibility
                                            if visibility != VisibilityStatus.VISIBLE
                                            else VisibilityStatus.ANNOTATION
                                        ),
                                        flags=frozenset(link_flags),
                                        attributes={"target": target, "display": display_str},
                                    )
                                )

            return InspectionReport(
                document_id=document_id,
                file_type=DocumentType.XLSX,
                segments=segments,
                limitations=self.limitations(),
                stats={
                    "sheet_count": len(wb_formulas.worksheets),
                    "hidden_sheets": hidden_sheets,
                    "formula_count": formula_count,
                    "comment_count": comment_count,
                    "hyperlink_count": hyperlink_count,
                    "has_vba_macros": has_vba,
                },
            )
        finally:
            wb_formulas.close()
            wb_cached.close()
