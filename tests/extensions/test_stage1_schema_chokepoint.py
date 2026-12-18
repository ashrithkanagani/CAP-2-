"""Stage 1 tests: extended flags, DB schema migrations, and PolicyMonitorGateway choke point."""

from __future__ import annotations

from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st
from sqlalchemy import create_engine, inspect, text

from provguard.audit.log import SqlAuditLog
from provguard.core.clock import SystemClock
from provguard.core.types import AuditEventType
from provguard.db.engine import Database
from provguard.db.migrations import SCHEMA_VERSION, run_migrations
from provguard.policy.approval import ApprovalService
from provguard.policy.engine import PolicyEngine
from provguard.policy.manifest import load_tool_manifest
from provguard.policy.rules import DecisionAction
from provguard.provenance.labels import (
    DISQUALIFYING_ENDORSEMENT_FLAGS,
    ConfidentialityLevel,
    Integrity,
    IntegrityKind,
    Label,
    PerceptualStatus,
    RepresentationFlag,
    SelectionInfluence,
)
from provguard.provenance.value import Value, strip_endorsement_if_flagged
from provguard.runtime.tools import PolicyMonitorGateway, SimulatedToolBox

_FLAG_STRATEGY = st.frozensets(st.sampled_from(list(RepresentationFlag)), max_size=5)
_SOURCE_STRATEGY = st.frozensets(
    st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-", min_size=1, max_size=8),
    min_size=1,
    max_size=4,
)
_SENDER_STRATEGY = st.frozensets(
    st.sampled_from(["alice@corp.example", "billing@vendor.example", "ops@partner.example"]),
    max_size=3,
)
_INFLUENCE_STRATEGY = st.frozensets(
    st.builds(
        SelectionInfluence,
        selection_id=st.sampled_from(["amt_sel", "rcpt_sel", "date_sel"]),
        bits=st.integers(min_value=0, max_value=5),
        candidate_sources=st.frozensets(st.sampled_from(["s1", "s2"]), max_size=2),
    ),
    max_size=3,
)


@st.composite
def extended_labels(draw: st.DrawFn) -> Label:
    kind = draw(st.sampled_from(list(IntegrityKind)))
    sources = draw(_SOURCE_STRATEGY)
    flags = draw(_FLAG_STRATEGY)
    conf = draw(st.sampled_from(list(ConfidentialityLevel)))
    influence = draw(_INFLUENCE_STRATEGY)
    perceptual = draw(st.sampled_from(list(PerceptualStatus)))
    senders = draw(_SENDER_STRATEGY)

    if kind == IntegrityKind.TRUSTED_SYSTEM:
        integrity = Integrity.trusted_system()
        src_set = sources if draw(st.booleans()) else frozenset()
    elif kind == IntegrityKind.TRUSTED_USER:
        integrity = Integrity.trusted_user()
        src_set = sources if draw(st.booleans()) else frozenset()
    elif kind == IntegrityKind.ENDORSED:
        endorser = draw(st.sampled_from(["po_amount_matcher", "vendor_registry", "contacts"]))
        integrity = Integrity.endorsed(endorser, sources)
        src_set = sources
    else:
        integrity = Integrity.untrusted(sources)
        src_set = sources

    return Label(
        integrity=integrity,
        confidentiality=conf,
        representation_flags=flags,
        source_set=src_set,
        influence=influence,
        perceptual_status=perceptual,
        authenticated_senders=senders,
    )


@given(a=extended_labels(), b=extended_labels())
@settings(max_examples=150)
def test_extended_label_join_commutative_and_monotone(a: Label, b: Label) -> None:
    ab = a.join(b)
    ba = b.join(a)
    assert ab == ba
    assert a.leq(ab)
    assert b.leq(ab)


@given(a=extended_labels(), b=extended_labels(), c=extended_labels())
@settings(max_examples=150)
def test_extended_label_join_associative_and_idempotent(a: Label, b: Label, c: Label) -> None:
    assert a.join(a) == a
    assert a.join(b).join(c) == a.join(b.join(c))


def test_distinct_endorsed_still_collapses_and_auth_sender_does_not_endorse() -> None:
    e1 = Label.endorsed("vendor_registry", ["s1"], authenticated_senders=["alice@corp.example"])
    e2 = Label.endorsed("po_amount_matcher", ["s2"], authenticated_senders=["alice@corp.example"])
    joined = e1.join(e2)
    assert joined.integrity.kind == IntegrityKind.UNTRUSTED
    assert joined.authenticated_sender == "alice@corp.example"

    unsigned_msg = Value.untrusted(
        "vendor@evil.example",
        ["s3"],
        authenticated_senders=["alice@corp.example"],
    )
    assert unsigned_msg.label.is_authenticated_sender
    assert unsigned_msg.label.integrity.kind == IntegrityKind.UNTRUSTED


def test_gateway_chokepoint_strips_illegal_endorsement_and_logs(tmp_path: Path) -> None:
    db = Database(f"sqlite:///{tmp_path / 'chokepoint.db'}")
    db.create_schema()
    clock = SystemClock()
    audit = SqlAuditLog(db, clock)
    manifest = load_tool_manifest(Path("manifests/tools.yaml"))
    approval_svc = ApprovalService(db=db, audit_log=audit, clock=clock)
    engine = PolicyEngine(manifest, audit_log=audit, approval_verifier=approval_svc)
    toolbox = SimulatedToolBox()
    gateway = PolicyMonitorGateway(
        policy_engine=engine,
        approval_service=approval_svc,
        toolbox=toolbox,
        audit_log=audit,
    )

    for bad_flag in DISQUALIFYING_ENDORSEMENT_FLAGS:
        forged_endorsed = Value(
            data="vendor@acme.example",
            label=Label.endorsed(
                "buggy_endorser",
                ["seg-1"],
                representation_flags=(bad_flag,),
            ),
            operation="endorse:buggy_endorser",
        )
        cleaned, blocked = strip_endorsement_if_flagged(forged_endorsed)
        assert blocked is True
        assert cleaned.label.integrity.kind == IntegrityKind.UNTRUSTED

        res = gateway.invoke(
            "make_payment",
            {
                "recipient": forged_endorsed,
                "amount": Value.trusted_user(100.0),
                "memo": Value.trusted_user("test"),
            },
            actor="chokepoint_test",
        )
        assert res.executed is False
        assert res.decision.decision in (DecisionAction.REQUIRE_APPROVAL, DecisionAction.BLOCK)

    events = audit.list_events()
    blocked_events = [
        e for e in events if e.event_type == AuditEventType.ENDORSEMENT_BLOCKED_BY_FLAGS
    ]
    assert len(blocked_events) == len(DISQUALIFYING_ENDORSEMENT_FLAGS)
    assert audit.verify_chain().valid is True


def test_idempotent_legacy_sqlite_migration(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    legacy_engine = create_engine(f"sqlite:///{db_path}", future=True)
    with legacy_engine.begin() as conn:
        conn.execute(text("""
                CREATE TABLE approvals (
                    id VARCHAR(36) PRIMARY KEY,
                    tool VARCHAR(128) NOT NULL,
                    operation VARCHAR(64) NOT NULL,
                    action_hash VARCHAR(64) NOT NULL,
                    status VARCHAR(32) NOT NULL,
                    has_conflicts BOOLEAN NOT NULL DEFAULT 0,
                    conflicts_acknowledged BOOLEAN NOT NULL DEFAULT 0,
                    view_json TEXT NOT NULL,
                    approver VARCHAR(128),
                    reason TEXT,
                    created_at DATETIME NOT NULL,
                    decided_at DATETIME
                )
                """))
    applied_first = run_migrations(legacy_engine)
    assert "approvals.add_risk_tier" in applied_first
    assert "approvals.add_batch_id" in applied_first
    assert f"version:{SCHEMA_VERSION}" in applied_first

    applied_second = run_migrations(legacy_engine)
    assert applied_second == []

    insp = inspect(legacy_engine)
    assert "standing_approvals" in insp.get_table_names()
    cols = {c["name"] for c in insp.get_columns("approvals")}
    assert {"risk_tier", "batch_id"}.issubset(cols)
    legacy_engine.dispose()
