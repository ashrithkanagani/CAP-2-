"""Tests for isolated storage outside the webroot and filename sanitization."""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest

from provguard.core.exceptions import StorageSecurityError
from provguard.ingest.storage import LocalFileStorage, sanitize_filename


def test_storage_rejects_webroot_overlap(tmp_path: Path) -> None:
    webroot = tmp_path / "public"
    with pytest.raises(StorageSecurityError):
        LocalFileStorage(storage_dir=webroot / "uploads", webroot_dir=webroot)


def test_store_read_delete_roundtrip(tmp_path: Path) -> None:
    storage_dir = tmp_path / "uploads"
    webroot_dir = tmp_path / "public"
    storage = LocalFileStorage(storage_dir=storage_dir, webroot_dir=webroot_dir)

    doc_id = str(uuid.uuid4())
    stored = storage.store(doc_id, b"secret-document-bytes")

    assert stored.document_id == doc_id
    assert stored.storage_path.parent == storage_dir.resolve()
    assert stored.storage_path.name == f"{doc_id}.bin"
    assert not stored.storage_path.resolve().is_relative_to(webroot_dir.resolve())
    assert storage.read(stored.storage_path) == b"secret-document-bytes"

    storage.delete(stored.storage_path)
    assert not stored.storage_path.exists()


def test_store_rejects_invalid_or_traversal_document_id(tmp_path: Path) -> None:
    storage = LocalFileStorage(
        storage_dir=tmp_path / "uploads",
        webroot_dir=tmp_path / "public",
    )
    with pytest.raises(StorageSecurityError):
        storage.store("../etc/passwd", b"data")
    with pytest.raises(StorageSecurityError):
        storage.store("not-a-uuid", b"data")


def test_read_and_delete_block_path_traversal(tmp_path: Path) -> None:
    storage = LocalFileStorage(
        storage_dir=tmp_path / "uploads",
        webroot_dir=tmp_path / "public",
    )
    outside = tmp_path / "outside.txt"
    outside.write_text("do not read", encoding="utf-8")

    with pytest.raises(StorageSecurityError):
        storage.read(outside)
    with pytest.raises(StorageSecurityError):
        storage.read(storage.storage_dir / ".." / "outside.txt")
    with pytest.raises(StorageSecurityError):
        storage.delete(outside)


def test_sanitize_filename_strips_paths_and_unsafe_chars() -> None:
    assert sanitize_filename("../../evil/..\\invoice (1).pdf") == "invoice__1_.pdf"
    assert sanitize_filename(None) == "upload.bin"
    assert sanitize_filename("...") == "upload.bin"
