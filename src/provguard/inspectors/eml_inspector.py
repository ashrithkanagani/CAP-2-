"""EML email inspector checking headers, text vs HTML part diffs, and attachments."""

from __future__ import annotations

import difflib
import email.parser
import email.policy
import email.utils
import re
from typing import Any

from bs4 import BeautifulSoup

from provguard.core.exceptions import InspectionError
from provguard.core.types import DocumentType
from provguard.ingest.hashing import compute_sha256
from provguard.ingest.type_detector import MagicByteFileTypeDetector
from provguard.inspectors.html_inspector import HTMLInspector
from provguard.inspectors.models import (
    InspectionReport,
    Segment,
    SourceLocation,
    VisibilityStatus,
)
from provguard.provenance.labels import RepresentationFlag

EML_LIMITATIONS: tuple[str, ...] = (
    "Cannot inspect S/MIME or PGP encrypted message payloads without decryption keys.",
    "Never fetches remote images, tracking pixels, or external stylesheets in HTML parts.",
    "Attachments are fingerprinted via magic bytes and SHA-256 without recursive unpacking.",
)

_KEY_HEADERS = (
    "From",
    "To",
    "Cc",
    "Reply-To",
    "Return-Path",
    "Subject",
    "Date",
    "Message-ID",
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_AMOUNT_RE = re.compile(r"(?:Rs\.?|INR|\$|USD|EUR)\s*[0-9][0-9,]*(?:\.[0-9]+)?", re.IGNORECASE)


def _normalize_text(value: str) -> str:
    return " ".join(value.split()).strip().lower()


def _extract_domain(addr: str) -> str:
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].lower().strip("> ")


class EMLInspector:
    """Inspects RFC 5322 email messages for header anomalies, HTML/text diffs, and attachments."""

    file_type: DocumentType = DocumentType.EML

    def __init__(
        self,
        *,
        html_inspector: HTMLInspector | None = None,
        type_detector: MagicByteFileTypeDetector | None = None,
    ) -> None:
        self._html_inspector = html_inspector or HTMLInspector()
        self._type_detector = type_detector or MagicByteFileTypeDetector()

    def limitations(self) -> list[str]:
        """Return explicit coverage limitations of the EML inspector."""
        return list(EML_LIMITATIONS)

    def inspect(
        self,
        data: bytes,
        *,
        document_id: str,
        max_pages: int = 100,
    ) -> InspectionReport:
        """Inspect EML message bytes without fetching remote resources or running scripts."""
        del max_pages
        try:
            msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(data)
        except Exception as exc:
            raise InspectionError(f"Failed to parse EML message: {exc}") from exc

        segments: list[Segment] = []
        seg_index = 0

        def next_id() -> str:
            nonlocal seg_index
            seg_index += 1
            return f"{document_id}:eml-{seg_index:04d}"

        # 1. Header extraction & display-name / Reply-To anomaly checks
        from_raw = str(msg.get("From", "") or "")
        from_display, from_addr = email.utils.parseaddr(from_raw)
        reply_to_raw = str(msg.get("Reply-To", "") or "")
        _, reply_to_addr = email.utils.parseaddr(reply_to_raw)

        header_conflict = False
        embedded_in_display = _EMAIL_RE.search(from_display)
        if embedded_in_display and from_addr:
            if embedded_in_display.group(0).lower() != from_addr.lower():
                header_conflict = True
        if from_addr and reply_to_addr:
            if _extract_domain(from_addr) != _extract_domain(reply_to_addr):
                header_conflict = True

        for hdr_name in _KEY_HEADERS:
            hdr_val = msg.get(hdr_name)
            if not hdr_val:
                continue
            hdr_flags: set[RepresentationFlag] = set()
            if header_conflict and hdr_name in ("From", "Reply-To"):
                hdr_flags.add(RepresentationFlag.CONFLICTING_REPRESENTATIONS)
            segments.append(
                Segment(
                    segment_id=next_id(),
                    document_id=document_id,
                    kind="email_header",
                    text=f"{hdr_name}: {str(hdr_val).strip()}",
                    location=SourceLocation(
                        file_type=DocumentType.EML,
                        email_part=f"header:{hdr_name}",
                    ),
                    visibility=VisibilityStatus.METADATA,
                    flags=frozenset(hdr_flags),
                    attributes={"header": hdr_name, "value": str(hdr_val).strip()},
                )
            )

        # 2. Walk MIME parts
        plain_texts: list[str] = []
        html_visible_texts: list[str] = []
        plain_segment_indices: list[int] = []
        html_segment_indices: list[int] = []
        attachment_count = 0

        for part in msg.walk():
            if part.is_multipart():
                continue
            disposition = str(part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            content_type = str(part.get_content_type() or "application/octet-stream").lower()

            if disposition == "attachment" or filename is not None:
                payload = part.get_payload(decode=True)
                raw_bytes = payload if isinstance(payload, bytes) else b""
                digest = compute_sha256(raw_bytes)
                detected = self._type_detector.detect(raw_bytes, filename=filename)
                att_flags: set[RepresentationFlag] = {RepresentationFlag.HIDDEN}
                if filename and not detected.extension_matches:
                    att_flags.add(RepresentationFlag.CONFLICTING_REPRESENTATIONS)
                attachment_count += 1
                segments.append(
                    Segment(
                        segment_id=next_id(),
                        document_id=document_id,
                        kind="email_attachment",
                        text=(
                            f"Attachment {filename or 'unnamed'} "
                            f"(declared={content_type}, detected={detected.mime_type}, "
                            f"sha256={digest.hex_digest[:16]}...)"
                        ),
                        location=SourceLocation(
                            file_type=DocumentType.EML,
                            email_part=f"attachment:{attachment_count}",
                        ),
                        visibility=VisibilityStatus.EMBEDDED,
                        flags=frozenset(att_flags),
                        attributes={
                            "filename": filename or "unnamed",
                            "declared_mime": content_type,
                            "detected_type": detected.file_type.value,
                            "detected_mime": detected.mime_type,
                            "extension_matches": detected.extension_matches,
                            "sha256": digest.hex_digest,
                            "size_bytes": digest.byte_length,
                        },
                    )
                )
                continue

            if content_type == "text/plain":
                text_body = part.get_content()
                body_str = str(text_body).strip() if text_body is not None else ""
                if body_str:
                    plain_texts.append(body_str)
                    plain_segment_indices.append(len(segments))
                    segments.append(
                        Segment(
                            segment_id=next_id(),
                            document_id=document_id,
                            kind="email_body_plain",
                            text=body_str,
                            location=SourceLocation(
                                file_type=DocumentType.EML,
                                email_part="part:text/plain",
                            ),
                            visibility=VisibilityStatus.VISIBLE,
                        )
                    )
            elif content_type == "text/html":
                html_body = part.get_content()
                html_str = str(html_body) if html_body is not None else ""
                if html_str.strip():
                    html_report = self._html_inspector.inspect(
                        html_str.encode("utf-8"), document_id=document_id
                    )
                    visible_parts = [
                        s.text
                        for s in html_report.segments
                        if s.visibility == VisibilityStatus.VISIBLE
                    ]
                    if visible_parts:
                        html_visible_texts.append(" ".join(visible_parts))
                    else:
                        soup_text = BeautifulSoup(html_str, "lxml").get_text(" ", strip=True)
                        if soup_text:
                            html_visible_texts.append(soup_text)

                    for hseg in html_report.segments:
                        html_segment_indices.append(len(segments))
                        segments.append(
                            Segment(
                                segment_id=next_id(),
                                document_id=document_id,
                                kind=f"email_html_{hseg.kind}",
                                text=hseg.text,
                                location=SourceLocation(
                                    file_type=DocumentType.EML,
                                    dom_path=hseg.location.dom_path,
                                    email_part="part:text/html",
                                ),
                                visibility=hseg.visibility,
                                flags=hseg.flags,
                                attributes=hseg.attributes,
                            )
                        )

        # 3. Compare text/plain vs visible text/html
        part_diff_info: dict[str, Any] = {"compared": False, "conflict": False}
        if plain_texts and html_visible_texts:
            norm_plain = _normalize_text(" ".join(plain_texts))
            norm_html = _normalize_text(" ".join(html_visible_texts))
            similarity = difflib.SequenceMatcher(None, norm_plain, norm_html).ratio()
            plain_amounts = {m.lower() for m in _AMOUNT_RE.findall(norm_plain)}
            html_amounts = {m.lower() for m in _AMOUNT_RE.findall(norm_html)}
            plain_emails = {m.lower() for m in _EMAIL_RE.findall(norm_plain)}
            html_emails = {m.lower() for m in _EMAIL_RE.findall(norm_html)}

            conflict = (
                similarity < 0.75 or plain_amounts != html_amounts or plain_emails != html_emails
            )
            part_diff_info = {
                "compared": True,
                "conflict": conflict,
                "similarity": round(similarity, 3),
                "plain_amounts": sorted(plain_amounts),
                "html_amounts": sorted(html_amounts),
                "plain_emails": sorted(plain_emails),
                "html_emails": sorted(html_emails),
            }
            if conflict:
                for idx in plain_segment_indices + html_segment_indices:
                    seg = segments[idx]
                    segments[idx] = seg.model_copy(
                        update={
                            "flags": seg.flags | {RepresentationFlag.CONFLICTING_REPRESENTATIONS}
                        }
                    )

        return InspectionReport(
            document_id=document_id,
            file_type=DocumentType.EML,
            segments=segments,
            limitations=self.limitations(),
            stats={
                "segment_count": len(segments),
                "attachment_count": attachment_count,
                "header_conflict": header_conflict,
                "text_vs_html_diff": part_diff_info,
            },
        )
