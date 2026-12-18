"""Document intake service orchestrating hashing, type detection, storage, and auditing."""

from __future__ import annotations

import json
import uuid
from datetime import UTC
from typing import Any, BinaryIO

from sqlalchemy import select

from provguard.config import ProvGuardSettings
from provguard.core.exceptions import (
    DocumentNotFoundError,
    FileTooLargeError,
    UnsupportedFileTypeError,
)
from provguard.core.protocols import (
    AuditLogProtocol,
    ClockProtocol,
    FileStorageProtocol,
    FileTypeDetectorProtocol,
)
from provguard.core.types import (
    AuditEventType,
    DocumentMetadata,
    DocumentStatus,
    DocumentType,
)
from provguard.db.engine import Database
from provguard.db.models import DocumentRecord
from provguard.ingest.hashing import read_and_hash_stream
from provguard.ingest.storage import sanitize_filename


def _record_to_metadata(record: DocumentRecord) -> DocumentMetadata:
    parsed_meta = json.loads(record.metadata_json)
    if not isinstance(parsed_meta, dict):
        parsed_meta = {}
    return DocumentMetadata(
        id=record.id,
        sha256=record.sha256,
        original_filename=record.original_filename,
        declared_mime=record.declared_mime,
        detected_mime=record.detected_mime,
        file_type=DocumentType(record.file_type),
        size_bytes=record.size_bytes,
        storage_path=record.storage_path,
        status=DocumentStatus(record.status),
        metadata=parsed_meta,
        created_at=record.created_at,
    )


class IngestService:
    """Coordinates intake validation, isolated storage, DB persistence, and audit logging."""

    def __init__(
        self,
        *,
        db: Database,
        detector: FileTypeDetectorProtocol,
        storage: FileStorageProtocol,
        audit_log: AuditLogProtocol,
        settings: ProvGuardSettings,
        clock: ClockProtocol,
    ) -> None:
        self._db = db
        self._detector = detector
        self._storage = storage
        self._audit_log = audit_log
        self._settings = settings
        self._clock = clock

    def ingest_upload(
        self,
        stream: BinaryIO,
        filename: str | None,
        declared_mime: str | None = None,
        actor: str = "api",
    ) -> DocumentMetadata:
        """Validate, hash, isolate, persist, and audit an uploaded document."""
        safe_name = sanitize_filename(filename)

        try:
            data, digest = read_and_hash_stream(stream, max_bytes=self._settings.max_upload_bytes)
        except FileTooLargeError:
            self._audit_log.append(
                event_type=AuditEventType.DOCUMENT_REJECTED,
                actor=actor,
                payload={
                    "filename": safe_name,
                    "reason": "file_too_large",
                    "max_upload_bytes": self._settings.max_upload_bytes,
                },
            )
            raise

        detected = self._detector.detect(data, filename=safe_name)
        if (
            detected.file_type == DocumentType.UNKNOWN
            or detected.file_type not in self._settings.allowed_file_types
        ):
            self._audit_log.append(
                event_type=AuditEventType.DOCUMENT_REJECTED,
                actor=actor,
                payload={
                    "filename": safe_name,
                    "sha256": digest.hex_digest,
                    "detected_type": detected.file_type.value,
                    "detected_mime": detected.mime_type,
                    "magic_signature": detected.magic_signature,
                    "reason": "unsupported_file_type",
                },
            )
            raise UnsupportedFileTypeError(
                f"Rejected file {safe_name!r}: detected type {detected.file_type.value} "
                f"({detected.mime_type}) is not permitted"
            )

        document_id = str(uuid.uuid4())
        stored = self._storage.store(document_id, data)
        created_at = self._clock.now().astimezone(UTC)

        extra_metadata: dict[str, Any] = {
            "magic_signature": detected.magic_signature,
            "detection_confidence": detected.confidence,
            "extension_matches": detected.extension_matches,
        }

        record = DocumentRecord(
            id=document_id,
            sha256=stored.sha256,
            original_filename=safe_name,
            declared_mime=declared_mime,
            detected_mime=detected.mime_type,
            file_type=detected.file_type.value,
            size_bytes=stored.size_bytes,
            storage_path=str(stored.storage_path),
            status=DocumentStatus.INGESTED.value,
            metadata_json=json.dumps(extra_metadata, sort_keys=True),
            created_at=created_at,
        )

        try:
            with self._db.session() as session:
                session.add(record)
        except Exception:
            self._storage.delete(stored.storage_path)
            raise

        self._audit_log.append(
            event_type=AuditEventType.DOCUMENT_UPLOADED,
            actor=actor,
            document_id=document_id,
            payload={
                "filename": safe_name,
                "sha256": stored.sha256,
                "file_type": detected.file_type.value,
                "detected_mime": detected.mime_type,
                "declared_mime": declared_mime,
                "size_bytes": stored.size_bytes,
                "extension_matches": detected.extension_matches,
                "magic_signature": detected.magic_signature,
            },
        )

        return DocumentMetadata(
            id=document_id,
            sha256=stored.sha256,
            original_filename=safe_name,
            declared_mime=declared_mime,
            detected_mime=detected.mime_type,
            file_type=detected.file_type,
            size_bytes=stored.size_bytes,
            storage_path=str(stored.storage_path),
            status=DocumentStatus.INGESTED,
            metadata=extra_metadata,
            created_at=created_at,
        )

    def get_document(self, document_id: str) -> DocumentMetadata:
        """Fetch metadata for an uploaded document by ID."""
        with self._db.session() as session:
            record = session.execute(
                select(DocumentRecord).where(DocumentRecord.id == document_id)
            ).scalar_one_or_none()
            if record is None:
                raise DocumentNotFoundError(f"Document {document_id!r} not found")
            return _record_to_metadata(record)

    def list_documents(self, limit: int = 100, offset: int = 0) -> list[DocumentMetadata]:
        """List uploaded documents in descending creation order."""
        with self._db.session() as session:
            rows = (
                session.execute(
                    select(DocumentRecord)
                    .order_by(DocumentRecord.created_at.desc())
                    .offset(offset)
                    .limit(limit)
                )
                .scalars()
                .all()
            )
            return [_record_to_metadata(row) for row in rows]
