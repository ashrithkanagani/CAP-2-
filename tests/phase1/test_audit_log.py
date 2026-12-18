"""Tests for the append-only hash-chained audit log and tamper detection."""

from __future__ import annotations

from sqlalchemy import delete, update

from provguard.audit.log import GENESIS_HASH, SqlAuditLog
from provguard.core.types import AuditEventType
from provguard.db.engine import Database
from provguard.db.models import AuditEventRecord


def test_audit_chain_links_from_genesis_and_verifies(audit_log: SqlAuditLog) -> None:
    e1 = audit_log.append(
        event_type=AuditEventType.DOCUMENT_UPLOADED,
        actor="api",
        document_id="11111111-1111-4111-8111-111111111111",
        payload={"filename": "invoice.pdf", "size_bytes": 100},
    )
    e2 = audit_log.append(
        event_type=AuditEventType.DOCUMENT_REJECTED,
        actor="api",
        payload={"filename": "malware.exe", "reason": "unsupported_file_type"},
    )
    e3 = audit_log.append(
        event_type=AuditEventType.CHAIN_VERIFIED,
        actor="auditor",
        payload={"ok": True},
    )

    assert e1.seq == 1
    assert e1.prev_hash == GENESIS_HASH
    assert e2.seq == 2
    assert e2.prev_hash == e1.event_hash
    assert e3.seq == 3
    assert e3.prev_hash == e2.event_hash

    verification = audit_log.verify_chain()
    assert verification.valid is True
    assert verification.checked_count == 3
    assert verification.broken_at_seq is None


def test_tamper_payload_detected(test_db: Database, audit_log: SqlAuditLog) -> None:
    audit_log.append(AuditEventType.DOCUMENT_UPLOADED, "api", {"amount": 5000})
    audit_log.append(AuditEventType.DOCUMENT_UPLOADED, "api", {"amount": 6000})

    with test_db.session() as session:
        session.execute(
            update(AuditEventRecord)
            .where(AuditEventRecord.seq == 1)
            .values(payload_json='{"amount":50000}')
        )

    result = audit_log.verify_chain()
    assert result.valid is False
    assert result.broken_at_seq == 1
    assert result.reason is not None


def test_tamper_event_hash_detected(test_db: Database, audit_log: SqlAuditLog) -> None:
    audit_log.append(AuditEventType.DOCUMENT_UPLOADED, "api", {"step": 1})
    audit_log.append(AuditEventType.DOCUMENT_UPLOADED, "api", {"step": 2})

    with test_db.session() as session:
        session.execute(
            update(AuditEventRecord).where(AuditEventRecord.seq == 2).values(event_hash="f" * 64)
        )

    result = audit_log.verify_chain()
    assert result.valid is False
    assert result.broken_at_seq == 2


def test_tamper_prev_hash_detected(test_db: Database, audit_log: SqlAuditLog) -> None:
    audit_log.append(AuditEventType.DOCUMENT_UPLOADED, "api", {"step": 1})
    audit_log.append(AuditEventType.DOCUMENT_UPLOADED, "api", {"step": 2})

    with test_db.session() as session:
        session.execute(
            update(AuditEventRecord).where(AuditEventRecord.seq == 2).values(prev_hash="a" * 64)
        )

    result = audit_log.verify_chain()
    assert result.valid is False
    assert result.broken_at_seq == 2


def test_tamper_actor_or_timestamp_detected(test_db: Database, audit_log: SqlAuditLog) -> None:
    audit_log.append(AuditEventType.DOCUMENT_UPLOADED, "api", {"step": 1})

    with test_db.session() as session:
        session.execute(
            update(AuditEventRecord).where(AuditEventRecord.seq == 1).values(actor="attacker")
        )

    result = audit_log.verify_chain()
    assert result.valid is False
    assert result.broken_at_seq == 1


def test_tamper_delete_middle_row_detected(test_db: Database, audit_log: SqlAuditLog) -> None:
    audit_log.append(AuditEventType.DOCUMENT_UPLOADED, "api", {"step": 1})
    audit_log.append(AuditEventType.DOCUMENT_UPLOADED, "api", {"step": 2})
    audit_log.append(AuditEventType.DOCUMENT_UPLOADED, "api", {"step": 3})

    with test_db.session() as session:
        session.execute(delete(AuditEventRecord).where(AuditEventRecord.seq == 2))

    result = audit_log.verify_chain()
    assert result.valid is False
    assert result.broken_at_seq == 3


def test_tamper_non_canonical_payload_detected(test_db: Database, audit_log: SqlAuditLog) -> None:
    audit_log.append(AuditEventType.DOCUMENT_UPLOADED, "api", {"a": 1, "b": 2})

    with test_db.session() as session:
        session.execute(
            update(AuditEventRecord)
            .where(AuditEventRecord.seq == 1)
            .values(payload_json='{"a": 1, "b": 2}')
        )

    result = audit_log.verify_chain()
    assert result.valid is False
    assert result.broken_at_seq == 1
