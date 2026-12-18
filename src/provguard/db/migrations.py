"""Idempotent SQLite/SQLAlchemy database schema migrations."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import Engine, inspect, text

from provguard.db.base import Base

SCHEMA_VERSION = "2026_12_v3_sgcrs_risk"


def run_migrations(engine: Engine) -> list[str]:
    """Create missing tables and apply additive column migrations idempotently."""
    Base.metadata.create_all(bind=engine)
    applied: list[str] = []

    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())

    if "approvals" in existing_tables:
        cols = {col["name"] for col in inspector.get_columns("approvals")}
        with engine.begin() as conn:
            if "risk_tier" not in cols:
                conn.execute(
                    text("ALTER TABLE approvals ADD COLUMN risk_tier INTEGER NOT NULL DEFAULT 2")
                )
                applied.append("approvals.add_risk_tier")
            if "batch_id" not in cols:
                conn.execute(text("ALTER TABLE approvals ADD COLUMN batch_id VARCHAR(36)"))
                applied.append("approvals.add_batch_id")

    if "audit_events" in existing_tables:
        audit_cols = {col["name"] for col in inspector.get_columns("audit_events")}
        with engine.begin() as conn:
            if "risk_score" not in audit_cols:
                conn.execute(text("ALTER TABLE audit_events ADD COLUMN risk_score FLOAT"))
                applied.append("audit_events.add_risk_score")
            if "risk_tier" not in audit_cols:
                conn.execute(text("ALTER TABLE audit_events ADD COLUMN risk_tier VARCHAR(8)"))
                applied.append("audit_events.add_risk_tier")
            if "risk_factors_json" not in audit_cols:
                conn.execute(text("ALTER TABLE audit_events ADD COLUMN risk_factors_json TEXT"))
                applied.append("audit_events.add_risk_factors_json")
            if "risk_policy_sha256" not in audit_cols:
                conn.execute(
                    text("ALTER TABLE audit_events ADD COLUMN risk_policy_sha256 VARCHAR(64)")
                )
                applied.append("audit_events.add_risk_policy_sha256")

    if "schema_migrations" in inspector.get_table_names():
        with engine.begin() as conn:
            existing = conn.execute(
                text("SELECT version FROM schema_migrations WHERE version = :v"),
                {"v": SCHEMA_VERSION},
            ).fetchone()
            if existing is None:
                conn.execute(
                    text("INSERT INTO schema_migrations (version, applied_at) VALUES (:v, :ts)"),
                    {"v": SCHEMA_VERSION, "ts": datetime.now(UTC)},
                )
                applied.append(f"version:{SCHEMA_VERSION}")

    return applied
