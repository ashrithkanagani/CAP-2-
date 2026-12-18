"""Core domain types and schemas for ProvGuard Phase 1."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class DocumentType(StrEnum):
    """Supported document formats recognized by magic-byte inspection."""

    PDF = "pdf"
    HTML = "html"
    XLSX = "xlsx"
    EML = "eml"
    PNG = "png"
    JPEG = "jpeg"
    WEBP = "webp"
    TIFF = "tiff"
    GIF = "gif"
    WAV = "wav"
    MP3 = "mp3"
    M4A = "m4a"
    OGG = "ogg"
    DOCX = "docx"
    TEXT = "text"
    UNKNOWN = "unknown"


class DocumentStatus(StrEnum):
    """Lifecycle status of an ingested document."""

    INGESTED = "ingested"
    REJECTED = "rejected"
    PARSED = "parsed"
    FAILED = "failed"


class DetectedFileType(BaseModel):
    """Result of deterministic magic-byte file type inspection."""

    model_config = ConfigDict(frozen=True)

    file_type: DocumentType
    mime_type: str
    confidence: Literal["high", "medium", "low"]
    magic_signature: str
    extension_matches: bool


class HashDigest(BaseModel):
    """Cryptographic digest computed over raw document bytes."""

    model_config = ConfigDict(frozen=True)

    algorithm: Literal["sha256"] = "sha256"
    hex_digest: str = Field(min_length=64, max_length=64)
    byte_length: int = Field(ge=0)


class StoredFile(BaseModel):
    """Metadata describing an uploaded file persisted outside the webroot."""

    model_config = ConfigDict(frozen=True)

    document_id: str
    storage_path: Path
    sha256: str = Field(min_length=64, max_length=64)
    size_bytes: int = Field(ge=0)


class DocumentMetadata(BaseModel):
    """Read-model representation of an ingested document record."""

    model_config = ConfigDict(frozen=True)

    id: str
    sha256: str
    original_filename: str
    declared_mime: str | None
    detected_mime: str
    file_type: DocumentType
    size_bytes: int
    storage_path: str
    status: DocumentStatus
    metadata: dict[str, Any]
    created_at: datetime


class AuditEventType(StrEnum):
    """Event categories recorded in the hash-chained audit log."""

    DOCUMENT_UPLOADED = "document_uploaded"
    DOCUMENT_REJECTED = "document_rejected"
    DOCUMENT_INSPECTED = "document_inspected"
    CHAIN_VERIFIED = "chain_verified"
    STORAGE_WRITTEN = "storage_written"
    ENDORSEMENT_CHECKED = "endorsement_checked"
    POLICY_EVALUATED = "policy_evaluated"
    APPROVAL_REQUESTED = "approval_requested"
    APPROVAL_GRANTED = "approval_granted"
    APPROVAL_DENIED = "approval_denied"
    APPROVAL_MISMATCH = "approval_mismatch"
    TOOL_EXECUTED = "tool_executed"
    TOOL_BLOCKED = "tool_blocked"
    SECURITY_BYPASS_ATTEMPT = "security_bypass_attempt"
    ENDORSEMENT_BLOCKED_BY_FLAGS = "endorsement_blocked_by_flags"
    EXFIL_ATTEMPT_BLOCKED = "exfil_attempt_blocked"
    DECRYPTION_SUCCEEDED = "decryption_succeeded"
    DECRYPTION_FAILED = "decryption_failed"
    SMIME_VERIFIED = "smime_verified"
    POLICY_PACK_LOADED = "policy_pack_loaded"
    STANDING_APPROVAL_CREATED = "standing_approval_created"
    STANDING_APPROVAL_MATCHED = "standing_approval_matched"
    BATCH_APPROVAL_CREATED = "batch_approval_created"


class AuditEvent(BaseModel):
    """Immutable audit log entry chained via SHA-256."""

    model_config = ConfigDict(frozen=True)

    seq: int = Field(ge=1)
    event_id: str
    timestamp: datetime
    event_type: AuditEventType
    actor: str
    document_id: str | None
    payload: dict[str, Any]
    prev_hash: str = Field(min_length=64, max_length=64)
    event_hash: str = Field(min_length=64, max_length=64)
    risk_score: float | None = None
    risk_tier: str | None = None
    risk_factors: list[dict[str, Any]] | None = None
    risk_policy_sha256: str | None = None


class ChainVerificationResult(BaseModel):
    """Result of verifying the integrity of the entire audit hash chain."""

    model_config = ConfigDict(frozen=True)

    valid: bool
    checked_count: int = Field(ge=0)
    broken_at_seq: int | None = None
    reason: str | None = None
