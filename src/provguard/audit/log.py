"""Append-only SHA-256 hash-chained audit log."""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select

from provguard.core.protocols import ClockProtocol
from provguard.core.types import AuditEvent, AuditEventType, ChainVerificationResult
from provguard.db.engine import Database
from provguard.db.models import AuditEventRecord

GENESIS_HASH: str = "0" * 64


def canonical_json(data: Any) -> str:
    """Serialize data into deterministic canonical JSON."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_event_hash(
    *,
    seq: int,
    event_id: str,
    timestamp_iso: str,
    event_type: str,
    actor: str,
    document_id: str | None,
    payload_json: str,
    prev_hash: str,
) -> str:
    """Compute the SHA-256 hash binding an audit event to its predecessor."""
    envelope = {
        "seq": seq,
        "event_id": event_id,
        "timestamp_iso": timestamp_iso,
        "event_type": event_type,
        "actor": actor,
        "document_id": document_id,
        "payload_json": payload_json,
        "prev_hash": prev_hash,
    }
    return hashlib.sha256(canonical_json(envelope).encode("utf-8")).hexdigest()


def _record_to_event(record: AuditEventRecord) -> AuditEvent:
    parsed_payload = json.loads(record.payload_json)
    if not isinstance(parsed_payload, dict):
        parsed_payload = {"value": parsed_payload}
    parsed_factors: list[dict[str, Any]] | None = None
    if record.risk_factors_json is not None:
        raw_factors = json.loads(record.risk_factors_json)
        if isinstance(raw_factors, list):
            parsed_factors = raw_factors
    return AuditEvent(
        seq=record.seq,
        event_id=record.event_id,
        timestamp=datetime.fromisoformat(record.timestamp_iso),
        event_type=AuditEventType(record.event_type),
        actor=record.actor,
        document_id=record.document_id,
        payload=parsed_payload,
        prev_hash=record.prev_hash,
        event_hash=record.event_hash,
        risk_score=record.risk_score,
        risk_tier=record.risk_tier,
        risk_factors=parsed_factors,
        risk_policy_sha256=record.risk_policy_sha256,
    )


class SqlAuditLog:
    """Database-backed append-only hash-chained audit log."""

    def __init__(self, db: Database, clock: ClockProtocol) -> None:
        self._db = db
        self._clock = clock
        self._lock = threading.Lock()

    def append(
        self,
        event_type: AuditEventType,
        actor: str,
        payload: dict[str, Any],
        document_id: str | None = None,
        *,
        risk_score: float | None = None,
        risk_tier: str | None = None,
        risk_factors: list[dict[str, Any]] | None = None,
        risk_policy_sha256: str | None = None,
    ) -> AuditEvent:
        """Append a new event linked via SHA-256 to the previous chain head."""
        eff_score = risk_score if risk_score is not None else payload.get("risk_score")
        eff_tier = risk_tier if risk_tier is not None else payload.get("risk_tier")
        eff_factors = risk_factors if risk_factors is not None else payload.get("risk_factors")
        eff_policy_sha = (
            risk_policy_sha256
            if risk_policy_sha256 is not None
            else payload.get("risk_policy_sha256")
        )
        factors_json = canonical_json(eff_factors) if eff_factors is not None else None

        with self._lock, self._db.session() as session:
            last_row = session.execute(
                select(AuditEventRecord).order_by(AuditEventRecord.seq.desc()).limit(1)
            ).scalar_one_or_none()

            next_seq = (last_row.seq + 1) if last_row is not None else 1
            prev_hash = last_row.event_hash if last_row is not None else GENESIS_HASH
            event_id = str(uuid.uuid4())
            timestamp = self._clock.now().astimezone(UTC)
            timestamp_iso = timestamp.isoformat()
            payload_json = canonical_json(payload)

            event_hash = compute_event_hash(
                seq=next_seq,
                event_id=event_id,
                timestamp_iso=timestamp_iso,
                event_type=event_type.value,
                actor=actor,
                document_id=document_id,
                payload_json=payload_json,
                prev_hash=prev_hash,
            )

            record = AuditEventRecord(
                seq=next_seq,
                event_id=event_id,
                timestamp_iso=timestamp_iso,
                event_type=event_type.value,
                actor=actor,
                document_id=document_id,
                payload_json=payload_json,
                prev_hash=prev_hash,
                event_hash=event_hash,
                risk_score=float(eff_score) if eff_score is not None else None,
                risk_tier=str(eff_tier) if eff_tier is not None else None,
                risk_factors_json=factors_json,
                risk_policy_sha256=str(eff_policy_sha) if eff_policy_sha is not None else None,
            )
            session.add(record)

        return AuditEvent(
            seq=next_seq,
            event_id=event_id,
            timestamp=timestamp,
            event_type=event_type,
            actor=actor,
            document_id=document_id,
            payload=dict(payload),
            prev_hash=prev_hash,
            event_hash=event_hash,
            risk_score=float(eff_score) if eff_score is not None else None,
            risk_tier=str(eff_tier) if eff_tier is not None else None,
            risk_factors=list(eff_factors) if isinstance(eff_factors, list) else None,
            risk_policy_sha256=str(eff_policy_sha) if eff_policy_sha is not None else None,
        )

    def list_events(self, limit: int = 100, offset: int = 0) -> list[AuditEvent]:
        """List audit events in ascending sequence order."""
        with self._db.session() as session:
            rows = (
                session.execute(
                    select(AuditEventRecord)
                    .order_by(AuditEventRecord.seq.asc())
                    .offset(offset)
                    .limit(limit)
                )
                .scalars()
                .all()
            )
            return [_record_to_event(row) for row in rows]

    def verify_chain(self) -> ChainVerificationResult:
        """Verify monotonic sequences, predecessor linkage, and SHA-256 digests."""
        with self._db.session() as session:
            rows = (
                session.execute(select(AuditEventRecord).order_by(AuditEventRecord.seq.asc()))
                .scalars()
                .all()
            )

        expected_seq = 1
        expected_prev_hash = GENESIS_HASH

        for checked, row in enumerate(rows, start=0):
            if row.seq != expected_seq:
                return ChainVerificationResult(
                    valid=False,
                    checked_count=checked,
                    broken_at_seq=row.seq,
                    reason=(
                        f"Sequence discontinuity: expected seq={expected_seq}, got seq={row.seq}"
                    ),
                )

            if not hmac.compare_digest(row.prev_hash, expected_prev_hash):
                return ChainVerificationResult(
                    valid=False,
                    checked_count=checked,
                    broken_at_seq=row.seq,
                    reason=(
                        f"Hash chain break at seq={row.seq}: prev_hash does not match predecessor"
                    ),
                )

            try:
                parsed_payload = json.loads(row.payload_json)
            except json.JSONDecodeError:
                return ChainVerificationResult(
                    valid=False,
                    checked_count=checked,
                    broken_at_seq=row.seq,
                    reason=f"Corrupted payload_json at seq={row.seq}",
                )

            if canonical_json(parsed_payload) != row.payload_json:
                return ChainVerificationResult(
                    valid=False,
                    checked_count=checked,
                    broken_at_seq=row.seq,
                    reason=f"Non-canonical payload_json modification detected at seq={row.seq}",
                )

            recomputed_hash = compute_event_hash(
                seq=row.seq,
                event_id=row.event_id,
                timestamp_iso=row.timestamp_iso,
                event_type=row.event_type,
                actor=row.actor,
                document_id=row.document_id,
                payload_json=row.payload_json,
                prev_hash=row.prev_hash,
            )

            if not hmac.compare_digest(row.event_hash, recomputed_hash):
                return ChainVerificationResult(
                    valid=False,
                    checked_count=checked,
                    broken_at_seq=row.seq,
                    reason=f"Event digest mismatch at seq={row.seq}",
                )

            expected_seq += 1
            expected_prev_hash = row.event_hash

        return ChainVerificationResult(valid=True, checked_count=len(rows))
