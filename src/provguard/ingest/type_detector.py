"""Deterministic magic-byte file type detection."""

from __future__ import annotations

import io
import re
import zipfile
from pathlib import PurePosixPath
from typing import Literal

from provguard.core.types import DetectedFileType, DocumentType

_PDF_MAGIC = b"%PDF-"
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_JPEG_MAGIC = b"\xff\xd8\xff"
_GIF_MAGICS = (b"GIF87a", b"GIF89a")
_TIFF_MAGICS = (b"II*\x00", b"MM\x00*")
_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")

_HTML_PREFIX_RE = re.compile(
    r"^\s*(?:<!doctype\s+html\b|<html\b|<head\b|<body\b)",
    re.IGNORECASE,
)
_HTML_TAG_RE = re.compile(
    r"<(?:html|head|body|script|style|div|span|table|p|meta|title)\b[^>]*>",
    re.IGNORECASE,
)
_EML_HEADER_RE = re.compile(
    r"^(from|to|cc|bcc|subject|date|mime-version|message-id|received|return-path|content-type)\s*:",
    re.IGNORECASE,
)

_EXPECTED_EXTENSIONS: dict[DocumentType, frozenset[str]] = {
    DocumentType.PDF: frozenset({".pdf"}),
    DocumentType.HTML: frozenset({".html", ".htm", ".xhtml"}),
    DocumentType.XLSX: frozenset({".xlsx"}),
    DocumentType.EML: frozenset({".eml"}),
    DocumentType.PNG: frozenset({".png"}),
    DocumentType.JPEG: frozenset({".jpg", ".jpeg"}),
    DocumentType.WEBP: frozenset({".webp"}),
    DocumentType.TIFF: frozenset({".tif", ".tiff"}),
    DocumentType.GIF: frozenset({".gif"}),
    DocumentType.WAV: frozenset({".wav"}),
    DocumentType.MP3: frozenset({".mp3"}),
    DocumentType.M4A: frozenset({".m4a"}),
    DocumentType.OGG: frozenset({".ogg", ".oga"}),
    DocumentType.DOCX: frozenset({".docx"}),
    DocumentType.TEXT: frozenset({".txt", ".md", ".csv", ".log"}),
    DocumentType.UNKNOWN: frozenset(),
}


def _extract_extension(filename: str | None) -> str:
    if not filename:
        return ""
    normalized = filename.replace("\\", "/")
    return PurePosixPath(normalized).suffix.lower()


def _extension_matches(file_type: DocumentType, filename: str | None) -> bool:
    ext = _extract_extension(filename)
    if not ext:
        return False
    return ext in _EXPECTED_EXTENSIONS.get(file_type, frozenset())


def _inspect_ooxml_zip(data: bytes) -> tuple[DocumentType, str, str] | None:
    try:
        with zipfile.ZipFile(io.BytesIO(data), mode="r") as archive:
            names = set(archive.namelist())
    except zipfile.BadZipFile:
        return None

    has_content_types = "[Content_Types].xml" in names
    if has_content_types and (
        "xl/workbook.xml" in names or any(n.startswith("xl/") for n in names)
    ):
        return (
            DocumentType.XLSX,
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "PK+xl/workbook.xml",
        )
    if has_content_types and (
        "word/document.xml" in names or any(n.startswith("word/") for n in names)
    ):
        return (
            DocumentType.DOCX,
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "PK+word/document.xml",
        )
    return None


def _looks_like_mp3_frame_sync(data: bytes) -> bool:
    if len(data) < 16 or data[0] != 0xFF or data[1] not in (0xFB, 0xF3, 0xF2):
        return False
    bitrate_idx = (data[2] >> 4) & 0x0F
    samplerate_idx = (data[2] >> 2) & 0x03
    return bitrate_idx not in (0, 15) and samplerate_idx != 3


def _looks_like_eml(text: str) -> bool:
    header_block = re.split(r"\r?\n\r?\n", text, maxsplit=1)[0]
    lines = header_block.splitlines()
    if not lines:
        return False
    matched_headers: set[str] = set()
    for line in lines[:40]:
        if line.startswith((" ", "\t")):
            continue
        match = _EML_HEADER_RE.match(line)
        if match:
            matched_headers.add(match.group(1).lower())
        elif ":" not in line:
            return False
    return len(matched_headers) >= 2


def _looks_like_printable_text(text: str) -> bool:
    if not text:
        return False
    disallowed = sum(1 for ch in text[:4096] if ord(ch) < 32 and ch not in ("\n", "\r", "\t", "\f"))
    return disallowed == 0


class MagicByteFileTypeDetector:
    """Inspects raw byte signatures rather than trusting filenames or declared MIME types."""

    def detect(self, data: bytes, filename: str | None = None) -> DetectedFileType:
        """Detect file format deterministically from raw bytes."""
        if not data:
            return DetectedFileType(
                file_type=DocumentType.UNKNOWN,
                mime_type="application/octet-stream",
                confidence="low",
                magic_signature="empty",
                extension_matches=False,
            )

        if data.startswith(_PDF_MAGIC):
            return self._build(DocumentType.PDF, "application/pdf", "high", "%PDF-", filename)

        if data.startswith(_PNG_MAGIC):
            return self._build(DocumentType.PNG, "image/png", "high", "89504E470D0A1A0A", filename)

        if data.startswith(_JPEG_MAGIC):
            return self._build(DocumentType.JPEG, "image/jpeg", "high", "FFD8FF", filename)

        if data.startswith(_GIF_MAGICS):
            return self._build(
                DocumentType.GIF, "image/gif", "high", data[:6].decode("ascii"), filename
            )

        if data.startswith(_TIFF_MAGICS):
            return self._build(
                DocumentType.TIFF, "image/tiff", "high", data[:4].hex().upper(), filename
            )

        if len(data) >= 12 and data.startswith(b"RIFF") and data[8:12] == b"WEBP":
            return self._build(DocumentType.WEBP, "image/webp", "high", "RIFF+WEBP", filename)

        if len(data) >= 12 and data.startswith(b"RIFF") and data[8:12] == b"WAVE":
            return self._build(DocumentType.WAV, "audio/wav", "high", "RIFF+WAVE", filename)

        if data.startswith(b"OggS"):
            return self._build(DocumentType.OGG, "audio/ogg", "high", "OggS", filename)

        if len(data) >= 12 and data[4:8] == b"ftyp" and data[8:12] in (b"M4A ", b"M4B ", b"mp42"):
            return self._build(DocumentType.M4A, "audio/mp4", "high", "ftyp+M4A", filename)

        if data.startswith(b"ID3") or _looks_like_mp3_frame_sync(data):
            return self._build(DocumentType.MP3, "audio/mpeg", "medium", "ID3/MPEG-sync", filename)

        if data.startswith(_ZIP_MAGICS):
            ooxml = _inspect_ooxml_zip(data)
            if ooxml is not None:
                doc_type, mime_type, sig = ooxml
                return self._build(doc_type, mime_type, "high", sig, filename)
            return self._build(
                DocumentType.UNKNOWN, "application/zip", "high", "PK-generic-zip", filename
            )

        if b"\x00" in data[:8192]:
            hex_prefix = data[:8].hex().upper()
            return self._build(
                DocumentType.UNKNOWN,
                "application/octet-stream",
                "low",
                f"binary:{hex_prefix}",
                filename,
            )

        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            hex_prefix = data[:8].hex().upper()
            return self._build(
                DocumentType.UNKNOWN,
                "application/octet-stream",
                "low",
                f"non-utf8:{hex_prefix}",
                filename,
            )

        sample = text[:8192]
        if _HTML_PREFIX_RE.match(sample) or (
            "<html" in sample.lower() and _HTML_TAG_RE.search(sample) is not None
        ):
            return self._build(DocumentType.HTML, "text/html", "high", "utf8-html-markup", filename)

        if _looks_like_eml(sample):
            return self._build(
                DocumentType.EML, "message/rfc822", "high", "rfc5322-headers", filename
            )

        if _HTML_TAG_RE.search(sample) is not None and "</" in sample:
            return self._build(
                DocumentType.HTML, "text/html", "medium", "utf8-html-fragment", filename
            )

        if _looks_like_printable_text(text):
            return self._build(DocumentType.TEXT, "text/plain", "medium", "utf8-text", filename)

        return self._build(
            DocumentType.UNKNOWN,
            "application/octet-stream",
            "low",
            "unrecognized-text-control",
            filename,
        )

    def _build(
        self,
        file_type: DocumentType,
        mime_type: str,
        confidence: Literal["high", "medium", "low"],
        magic_signature: str,
        filename: str | None,
    ) -> DetectedFileType:
        return DetectedFileType(
            file_type=file_type,
            mime_type=mime_type,
            confidence=confidence,
            magic_signature=magic_signature,
            extension_matches=_extension_matches(file_type, filename),
        )
