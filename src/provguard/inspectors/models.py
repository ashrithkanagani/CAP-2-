"""Inspector output schemas for segments, locations, visibility, and reports."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field

from provguard.core.types import DocumentType
from provguard.provenance.labels import ConfidentialityLevel, RepresentationFlag
from provguard.provenance.value import Value


class VisibilityStatus(StrEnum):
    """Human-perceptibility classification of an extracted document segment."""

    VISIBLE = "visible"
    HIDDEN = "hidden"
    LOW_CONTRAST = "low_contrast"
    OFFPAGE = "offpage"
    METADATA = "metadata"
    ANNOTATION = "annotation"
    EMBEDDED = "embedded"


class SourceLocation(BaseModel):
    """Exact format-specific origin of a segment within a document."""

    model_config = ConfigDict(frozen=True)

    file_type: DocumentType
    page: int | None = None
    bbox: tuple[float, float, float, float] | None = None
    dom_path: str | None = None
    sheet: str | None = None
    cell: str | None = None
    email_part: str | None = None
    extra: dict[str, Any] = Field(default_factory=dict)


class Segment(BaseModel):
    """Atomic extracted unit of untrusted document content with provenance metadata."""

    model_config = ConfigDict(frozen=True)

    segment_id: str
    document_id: str
    kind: str
    text: str
    location: SourceLocation
    visibility: VisibilityStatus
    flags: frozenset[RepresentationFlag] = frozenset()
    attributes: dict[str, Any] = Field(default_factory=dict)

    def to_labelled_value(
        self,
        *,
        confidentiality: ConfidentialityLevel = ConfidentialityLevel.PUBLIC,
    ) -> Value[str]:
        """Wrap this segment's text in an immutable UNTRUSTED Value[str]."""
        sender = self.attributes.get("authenticated_sender")
        senders: tuple[str, ...] = (
            (str(sender),)
            if sender and RepresentationFlag.SIGNATURE_INVALID not in self.flags
            else ()
        )
        return Value.untrusted(
            data=self.text,
            source_ids=(self.segment_id,),
            confidentiality=confidentiality,
            representation_flags=self.flags,
            authenticated_senders=senders,
            operation=f"segment:{self.kind}",
        )


class InspectionReport(BaseModel):
    """Structured JSON-serializable output produced by a sandboxed format inspector."""

    model_config = ConfigDict(frozen=True)

    document_id: str
    file_type: DocumentType
    segments: list[Segment]
    limitations: list[str]
    stats: dict[str, Any] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)

    def to_labelled_values(
        self,
        *,
        confidentiality: ConfidentialityLevel = ConfidentialityLevel.PUBLIC,
    ) -> list[Value[str]]:
        """Convert all segments into provenance-labelled Value[str] objects."""
        return [seg.to_labelled_value(confidentiality=confidentiality) for seg in self.segments]


class FormatInspectorProtocol(Protocol):
    """Interface implemented by all per-format inspectors."""

    file_type: DocumentType

    def limitations(self) -> list[str]:
        """Return explicit security/coverage limitations for this format inspector."""
        ...

    def inspect(
        self,
        data: bytes,
        *,
        document_id: str,
        max_pages: int = 100,
    ) -> InspectionReport:
        """Inspect raw document bytes and return structured segments with visibility."""
        ...
