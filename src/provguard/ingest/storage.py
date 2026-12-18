"""Isolated file storage strictly outside the webroot."""

from __future__ import annotations

import os
import re
import uuid
from pathlib import Path, PurePosixPath

from provguard.core.exceptions import StorageSecurityError
from provguard.core.types import StoredFile
from provguard.ingest.hashing import compute_sha256

_SAFE_CHAR_RE = re.compile(r"[^A-Za-z0-9._-]")


def sanitize_filename(filename: str | None) -> str:
    """Strip paths and unsafe control characters from a user-supplied filename."""
    if not filename:
        return "upload.bin"
    posix_name = PurePosixPath(filename.replace("\\", "/")).name
    cleaned = _SAFE_CHAR_RE.sub("_", posix_name).strip("._")
    if not cleaned:
        return "upload.bin"
    return cleaned[:255]


def _validate_uuid(document_id: str) -> str:
    try:
        parsed = uuid.UUID(document_id)
    except ValueError as exc:
        raise StorageSecurityError(f"Invalid document_id UUID: {document_id!r}") from exc
    if str(parsed) != document_id.lower():
        raise StorageSecurityError(f"Non-canonical document_id UUID: {document_id!r}")
    return str(parsed)


class LocalFileStorage:
    """Stores uploaded documents outside the webroot under UUID-only filenames."""

    def __init__(self, storage_dir: Path, webroot_dir: Path) -> None:
        self._storage_dir = storage_dir.resolve()
        self._webroot_dir = webroot_dir.resolve()

        if (
            self._storage_dir == self._webroot_dir
            or self._storage_dir.is_relative_to(self._webroot_dir)
            or self._webroot_dir.is_relative_to(self._storage_dir)
        ):
            raise StorageSecurityError(
                f"storage_dir ({self._storage_dir}) must be strictly outside "
                f"webroot_dir ({self._webroot_dir})"
            )

        self._storage_dir.mkdir(parents=True, exist_ok=True)

    @property
    def storage_dir(self) -> Path:
        """Return resolved isolated storage directory."""
        return self._storage_dir

    def _assert_within_storage(self, candidate: Path) -> Path:
        resolved = candidate.resolve()
        if not resolved.is_relative_to(self._storage_dir) or resolved == self._storage_dir:
            raise StorageSecurityError(
                f"Path {resolved} escapes isolated storage directory {self._storage_dir}"
            )
        if resolved.is_relative_to(self._webroot_dir):
            raise StorageSecurityError(
                f"Path {resolved} falls inside webroot directory {self._webroot_dir}"
            )
        return resolved

    def store(self, document_id: str, data: bytes) -> StoredFile:
        """Atomically persist document bytes under `<uuid>.bin` outside the webroot."""
        canonical_id = _validate_uuid(document_id)
        target_path = self._assert_within_storage(self._storage_dir / f"{canonical_id}.bin")
        temp_path = self._assert_within_storage(
            self._storage_dir / f".tmp-{canonical_id}-{uuid.uuid4().hex}.bin"
        )

        try:
            temp_path.write_bytes(data)
            os.replace(temp_path, target_path)
        except Exception:
            if temp_path.exists():
                temp_path.unlink(missing_ok=True)
            raise

        digest = compute_sha256(data)
        return StoredFile(
            document_id=canonical_id,
            storage_path=target_path,
            sha256=digest.hex_digest,
            size_bytes=digest.byte_length,
        )

    def read(self, storage_path: Path) -> bytes:
        """Read bytes from an isolated storage path after boundary verification."""
        resolved = self._assert_within_storage(storage_path)
        return resolved.read_bytes()

    def delete(self, storage_path: Path) -> None:
        """Delete a stored artifact after boundary verification."""
        resolved = self._assert_within_storage(storage_path)
        resolved.unlink(missing_ok=True)
