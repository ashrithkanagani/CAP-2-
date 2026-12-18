"""Tests for magic-byte file type detection."""

from __future__ import annotations

from provguard.core.types import DocumentType
from provguard.ingest.type_detector import MagicByteFileTypeDetector
from tests.conftest import (
    make_generic_zip,
    make_minimal_ooxml_docx,
    make_minimal_ooxml_xlsx,
    make_minimal_pdf,
)


def test_detects_pdf_magic_bytes() -> None:
    detector = MagicByteFileTypeDetector()
    result = detector.detect(make_minimal_pdf(), filename="invoice.pdf")
    assert result.file_type == DocumentType.PDF
    assert result.mime_type == "application/pdf"
    assert result.confidence == "high"
    assert result.extension_matches is True


def test_detects_png_and_jpeg() -> None:
    detector = MagicByteFileTypeDetector()
    png = detector.detect(b"\x89PNG\r\n\x1a\nrest", filename="scan.png")
    jpeg = detector.detect(b"\xff\xd8\xff\xe0rest", filename="photo.jpg")
    assert png.file_type == DocumentType.PNG
    assert png.extension_matches is True
    assert jpeg.file_type == DocumentType.JPEG
    assert jpeg.extension_matches is True


def test_detects_ooxml_xlsx_and_docx_but_rejects_generic_zip() -> None:
    detector = MagicByteFileTypeDetector()
    xlsx = detector.detect(make_minimal_ooxml_xlsx(), filename="budget.xlsx")
    docx = detector.detect(make_minimal_ooxml_docx(), filename="memo.docx")
    generic_zip = detector.detect(make_generic_zip(), filename="archive.zip")

    assert xlsx.file_type == DocumentType.XLSX
    assert xlsx.extension_matches is True
    assert docx.file_type == DocumentType.DOCX
    assert docx.extension_matches is True
    assert generic_zip.file_type == DocumentType.UNKNOWN


def test_detects_html_and_eml_and_plain_text() -> None:
    detector = MagicByteFileTypeDetector()
    html = detector.detect(
        b"<!DOCTYPE html><html><body><p>Hello</p></body></html>",
        filename="page.html",
    )
    eml = detector.detect(
        b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Hi\r\n\r\nBody",
        filename="mail.eml",
    )
    txt = detector.detect(b"Plain notes about project status.\n", filename="notes.txt")

    assert html.file_type == DocumentType.HTML
    assert html.extension_matches is True
    assert eml.file_type == DocumentType.EML
    assert eml.extension_matches is True
    assert txt.file_type == DocumentType.TEXT
    assert txt.extension_matches is True


def test_extension_spoofing_uses_magic_bytes() -> None:
    detector = MagicByteFileTypeDetector()
    spoofed_html = detector.detect(
        b"<html><body><script>evil()</script></body></html>",
        filename="invoice.pdf",
    )
    spoofed_exe = detector.detect(b"MZ\x90\x00\x03\x00\x00\x00", filename="invoice.pdf")

    assert spoofed_html.file_type == DocumentType.HTML
    assert spoofed_html.extension_matches is False
    assert spoofed_exe.file_type == DocumentType.UNKNOWN
    assert spoofed_exe.extension_matches is False


def test_rejects_empty_and_invalid_utf8_binary() -> None:
    detector = MagicByteFileTypeDetector()
    assert detector.detect(b"", filename="empty.pdf").file_type == DocumentType.UNKNOWN
    assert detector.detect(b"\xff\xfe\xfa\xfb\x80", filename="blob.txt").file_type == (
        DocumentType.UNKNOWN
    )
