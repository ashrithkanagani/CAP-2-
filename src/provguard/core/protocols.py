"""Protocol interfaces for ProvGuard dependency injection."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Protocol

from provguard.core.types import (
    AuditEvent,
    AuditEventType,
    ChainVerificationResult,
    DetectedFileType,
    StoredFile,
)


class ClockProtocol(Protocol):
    """Time source abstraction for deterministic testing and auditing."""

    def now(self) -> datetime:
        """Return the current UTC datetime."""
        ...


class FileTypeDetectorProtocol(Protocol):
    """Magic-byte file type detector interface."""

    def detect(self, data: bytes, filename: str | None = None) -> DetectedFileType:
        """Inspect raw bytes (and optional filename) to determine file type."""
        ...


class FileStorageProtocol(Protocol):
    """Isolated artifact storage interface."""

    def store(self, document_id: str, data: bytes) -> StoredFile:
        """Persist document bytes under an isolated UUID key outside webroot."""
        ...

    def read(self, storage_path: Path) -> bytes:
        """Read bytes from an isolated storage path."""
        ...

    def delete(self, storage_path: Path) -> None:
        """Delete a stored document artifact."""
        ...


class AuditLogProtocol(Protocol):
    """Append-only hash-chained audit log interface."""

    def append(
        self,
        event_type: AuditEventType,
        actor: str,
        payload: dict[str, Any],
        document_id: str | None = None,
    ) -> AuditEvent:
        """Append a new tamper-evident event to the audit chain."""
        ...

    def list_events(self, limit: int = 100, offset: int = 0) -> list[AuditEvent]:
        """Return ordered audit events."""
        ...

    def verify_chain(self) -> ChainVerificationResult:
        """Verify hash-chain links and payload digests across all stored events."""
        ...
