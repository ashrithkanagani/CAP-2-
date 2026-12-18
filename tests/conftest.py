"""Shared pytest fixtures for ProvGuard."""

from __future__ import annotations

import io
import zipfile
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from provguard.api.app import create_app
from provguard.audit.log import SqlAuditLog
from provguard.config import ProvGuardSettings
from provguard.db.engine import Database


class FakeClock:
    """Deterministic UTC clock for reproducible tests."""

    def __init__(self, start: datetime | None = None) -> None:
        self._current = start or datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)

    def now(self) -> datetime:
        value = self._current
        self._current = self._current + timedelta(seconds=1)
        return value


def make_minimal_pdf(text: str = "Hello ProvGuard") -> bytes:
    """Create minimal valid PDF bytes."""
    body = f"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n" f"% {text}\n%%EOF\n"
    return body.encode("ascii")


def make_minimal_ooxml_xlsx() -> bytes:
    """Create minimal valid OOXML XLSX ZIP container bytes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w") as zf:
        zf.writestr("[Content_Types].xml", "<Types></Types>")
        zf.writestr("xl/workbook.xml", "<workbook></workbook>")
    return buf.getvalue()


def make_minimal_ooxml_docx() -> bytes:
    """Create minimal valid OOXML DOCX ZIP container bytes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w") as zf:
        zf.writestr("[Content_Types].xml", "<Types></Types>")
        zf.writestr("word/document.xml", "<document></document>")
    return buf.getvalue()


def make_generic_zip() -> bytes:
    """Create generic non-OOXML ZIP bytes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w") as zf:
        zf.writestr("notes.txt", "hello")
    return buf.getvalue()


@pytest.fixture()
def fake_clock() -> FakeClock:
    return FakeClock()


@pytest.fixture()
def isolated_settings(tmp_path: Path) -> ProvGuardSettings:
    storage_dir = tmp_path / "isolated_storage"
    webroot_dir = tmp_path / "webroot"
    webroot_dir.mkdir(parents=True, exist_ok=True)
    db_path = tmp_path / "provguard_test.db"
    return ProvGuardSettings(
        environment="test",
        database_url=f"sqlite:///{db_path.as_posix()}",
        storage_dir=storage_dir,
        webroot_dir=webroot_dir,
        max_upload_bytes=1024 * 1024,
        max_pdf_pages=50,
        parse_timeout_seconds=25.0,
    )


@pytest.fixture()
def test_db(isolated_settings: ProvGuardSettings) -> Iterator[Database]:
    db = Database(isolated_settings.database_url)
    db.create_schema()
    yield db
    db.dispose()


@pytest.fixture()
def audit_log(test_db: Database, fake_clock: FakeClock) -> SqlAuditLog:
    return SqlAuditLog(db=test_db, clock=fake_clock)


@pytest.fixture()
def api_client(isolated_settings: ProvGuardSettings, fake_clock: FakeClock) -> Iterator[TestClient]:
    app = create_app(settings=isolated_settings, clock=fake_clock)
    with TestClient(app) as client:
        yield client
