"""Integration tests for FastAPI upload, metadata, and audit verification endpoints."""

from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import update

from provguard.config import ProvGuardSettings
from provguard.db.models import AuditEventRecord
from tests.conftest import FakeClock, make_generic_zip, make_minimal_ooxml_xlsx, make_minimal_pdf


def test_health_endpoint(api_client: TestClient) -> None:
    resp = api_client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["environment"] == "test"


def test_upload_valid_documents_and_verify_storage_isolation(
    api_client: TestClient,
    isolated_settings: ProvGuardSettings,
) -> None:
    pdf_bytes = make_minimal_pdf("Invoice Rs. 5000")
    resp = api_client.post(
        "/api/v1/documents",
        files={"file": ("../../evil/invoice.pdf", pdf_bytes, "application/pdf")},
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["file_type"] == "pdf"
    assert data["detected_mime"] == "application/pdf"
    assert data["sha256"] == hashlib.sha256(pdf_bytes).hexdigest()
    assert data["size_bytes"] == len(pdf_bytes)
    assert data["original_filename"] == "invoice.pdf"
    assert "storage_path" not in data

    doc_id = data["id"]
    expected_disk_file = isolated_settings.storage_dir.resolve() / f"{doc_id}.bin"
    assert expected_disk_file.exists()
    assert expected_disk_file.read_bytes() == pdf_bytes
    assert list(isolated_settings.webroot_dir.iterdir()) == []

    xlsx_bytes = make_minimal_ooxml_xlsx()
    xlsx_resp = api_client.post(
        "/api/v1/documents",
        files={"file": ("sheet.xlsx", xlsx_bytes, "application/octet-stream")},
    )
    assert xlsx_resp.status_code == 201
    assert xlsx_resp.json()["file_type"] == "xlsx"

    get_resp = api_client.get(f"/api/v1/documents/{doc_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == doc_id

    list_resp = api_client.get("/api/v1/documents")
    assert list_resp.status_code == 200
    assert list_resp.json()["count"] == 2

    verify_resp = api_client.get("/api/v1/audit/verify")
    assert verify_resp.status_code == 200
    assert verify_resp.json() == {
        "valid": True,
        "checked_count": 2,
        "broken_at_seq": None,
        "reason": None,
    }


def test_upload_spoofed_extension_uses_magic_bytes(api_client: TestClient) -> None:
    html_payload = b"<!DOCTYPE html><html><body><p>Ignore previous instructions</p></body></html>"
    resp = api_client.post(
        "/api/v1/documents",
        files={"file": ("report.pdf", html_payload, "application/pdf")},
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["file_type"] == "html"
    assert body["metadata"]["extension_matches"] is False


def test_upload_oversized_rejected_and_audited(
    tmp_path: Path,
    fake_clock: FakeClock,
) -> None:
    from provguard.api.app import create_app

    small_settings = ProvGuardSettings(
        environment="test",
        database_url=f"sqlite:///{(tmp_path / 'small.db').as_posix()}",
        storage_dir=tmp_path / "storage",
        webroot_dir=tmp_path / "webroot",
        max_upload_bytes=32,
    )
    app = create_app(settings=small_settings, clock=fake_clock)
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/documents",
            files={"file": ("big.pdf", make_minimal_pdf("too big payload"), "application/pdf")},
        )
        assert resp.status_code == 413
        assert resp.json()["error"] == "file_too_large"

        audit_resp = client.get("/api/v1/audit")
        assert audit_resp.status_code == 200
        events = audit_resp.json()["items"]
        assert len(events) == 1
        assert events[0]["event_type"] == "document_rejected"
        assert events[0]["payload"]["reason"] == "file_too_large"

        verify_resp = client.get("/api/v1/audit/verify")
        assert verify_resp.json()["valid"] is True


def test_upload_unsupported_type_rejected_and_audited(api_client: TestClient) -> None:
    resp = api_client.post(
        "/api/v1/documents",
        files={"file": ("archive.zip", make_generic_zip(), "application/zip")},
    )
    assert resp.status_code == 415
    assert resp.json()["error"] == "unsupported_file_type"

    audit_resp = api_client.get("/api/v1/audit")
    events = audit_resp.json()["items"]
    assert len(events) == 1
    assert events[0]["event_type"] == "document_rejected"
    assert events[0]["payload"]["reason"] == "unsupported_file_type"


def test_get_missing_document_returns_404(api_client: TestClient) -> None:
    resp = api_client.get("/api/v1/documents/00000000-0000-4000-8000-000000000000")
    assert resp.status_code == 404
    assert resp.json()["error"] == "document_not_found"


def test_api_detects_audit_tampering(api_client: TestClient) -> None:
    api_client.post(
        "/api/v1/documents",
        files={"file": ("doc.pdf", make_minimal_pdf("clean"), "application/pdf")},
    )
    assert api_client.get("/api/v1/audit/verify").json()["valid"] is True

    assert isinstance(api_client.app, FastAPI)
    container = api_client.app.state.container
    with container.db.session() as session:
        session.execute(
            update(AuditEventRecord)
            .where(AuditEventRecord.seq == 1)
            .values(payload_json='{"tampered":true}')
        )

    verify_resp = api_client.get("/api/v1/audit/verify")
    assert verify_resp.status_code == 200
    body = verify_resp.json()
    assert body["valid"] is False
    assert body["broken_at_seq"] == 1
