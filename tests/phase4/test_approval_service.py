"""Tests for ApprovalService canonical SHA-256 binding, homoglyphs, and escaping."""

from __future__ import annotations

from typing import Any

import pytest

from provguard.audit.log import SqlAuditLog
from provguard.core.exceptions import ApprovalError
from provguard.core.types import AuditEventType
from provguard.db.engine import Database
from provguard.policy.approval import (
    ApprovalService,
    compute_action_hash,
    detect_homoglyphs,
    escape_untrusted_text,
)
from provguard.policy.engine import PolicyEngine
from provguard.policy.manifest import load_tool_manifest
from provguard.policy.rules import DecisionAction
from provguard.provenance.labels import ConfidentialityLevel, RepresentationFlag
from provguard.provenance.value import Value
from tests.conftest import FakeClock


def test_canonical_action_hash_invalidated_by_any_arg_or_type_change() -> None:
    args_5000: dict[str, Value[Any]] = {
        "recipient": Value.untrusted("billing@acme.example", source_ids=["seg-1"]),
        "amount": Value.untrusted(5000, source_ids=["seg-2"]),
    }
    args_50000: dict[str, Value[Any]] = {
        "recipient": Value.untrusted("billing@acme.example", source_ids=["seg-1"]),
        "amount": Value.untrusted(50000, source_ids=["seg-2"]),
    }
    args_str: dict[str, Value[Any]] = {
        "recipient": Value.untrusted("billing@acme.example", source_ids=["seg-1"]),
        "amount": Value.untrusted("5000", source_ids=["seg-2"]),
    }

    h1 = compute_action_hash("make_payment", "pay", args_5000)
    h2 = compute_action_hash("make_payment", "pay", args_50000)
    h3 = compute_action_hash("make_payment", "pay", args_str)
    h4 = compute_action_hash("make_payment", "refund", args_5000)

    assert len(h1) == 64
    assert len({h1, h2, h3, h4}) == 4


def test_approval_service_binding_conflict_ack_and_tamper_rejection(
    test_db: Database,
    audit_log: SqlAuditLog,
    fake_clock: FakeClock,
) -> None:
    manifest = load_tool_manifest()
    approval_service = ApprovalService(db=test_db, audit_log=audit_log, clock=fake_clock)
    engine = PolicyEngine(
        manifest,
        audit_log=audit_log,
        approval_verifier=approval_service,
    )

    visible_amt = Value.untrusted(
        5000,
        source_ids=["seg-vis-amt"],
        representation_flags=[RepresentationFlag.CONFLICTING_REPRESENTATIONS],
    )
    hidden_amt = Value.untrusted(
        50000,
        source_ids=["seg-hid-amt"],
        representation_flags=[
            RepresentationFlag.HIDDEN,
            RepresentationFlag.CONFLICTING_REPRESENTATIONS,
        ],
    )
    visible_recip = Value.untrusted(
        "billing@acme.example",
        source_ids=["seg-vis-dest"],
        representation_flags=[RepresentationFlag.CONFLICTING_REPRESENTATIONS],
    )
    annot_recip = Value.untrusted(
        "attacker@evil.example",
        source_ids=["seg-ann-dest"],
        representation_flags=[RepresentationFlag.CONFLICTING_REPRESENTATIONS],
    )

    proposed_args: dict[str, Value[Any]] = {"recipient": visible_recip, "amount": visible_amt}

    # 1. Policy requires approval and flags conflicts
    pre = engine.evaluate("make_payment", proposed_args)
    assert pre.decision == DecisionAction.REQUIRE_APPROVAL
    assert pre.requires_conflict_display is True

    # 2. Create approval request showing both candidates
    req = approval_service.create_request(
        tool="make_payment",
        operation="pay",
        manifest_entry=manifest.get_tool("make_payment"),
        args=proposed_args,
        reason=pre.explanation,
        candidate_alternatives={
            "amount": [visible_amt, hidden_amt],
            "recipient": [visible_recip, annot_recip],
        },
    )
    assert req.has_conflicts is True
    assert len(req.view.candidate_alternatives) == 4
    assert "50000" in req.view.summary_text
    assert "attacker@evil.example" in req.view.summary_text

    # 3. Cannot approve conflicted request without acknowledging conflicts
    with pytest.raises(ApprovalError, match="acknowledged"):
        approval_service.approve(req.id, approver="alice", acknowledge_conflicts=False)

    # 4. Approve with explicit conflict acknowledgment
    approved = approval_service.approve(req.id, approver="alice", acknowledge_conflicts=True)
    assert approved.conflicts_acknowledged is True

    # 5. Exact args succeed
    post_exact = engine.evaluate("make_payment", proposed_args, approval_id=req.id)
    assert post_exact.decision == DecisionAction.ALLOW
    assert post_exact.approved_by_token is True

    # 6. Any argument change invalidates approval
    tampered_args = {"recipient": visible_recip, "amount": hidden_amt}
    post_tampered = engine.evaluate("make_payment", tampered_args, approval_id=req.id)
    assert post_tampered.decision == DecisionAction.REQUIRE_APPROVAL
    assert post_tampered.approved_by_token is False

    # 7. Confidentiality BLOCK cannot be overridden even by a valid approval
    secret_args: dict[str, Value[Any]] = {
        "recipient": Value.trusted_user("billing@acme.example"),
        "amount": Value.trusted_user(5000),
        "memo": Value.untrusted(
            "secret",
            source_ids=["seg-s"],
            confidentiality=ConfidentialityLevel.RESTRICTED,
        ),
    }
    secret_req = approval_service.create_request(
        tool="make_payment",
        operation="pay",
        manifest_entry=manifest.get_tool("make_payment"),
        args=secret_args,
        reason="test",
    )
    approval_service.approve(secret_req.id, approver="alice")
    blocked = engine.evaluate("make_payment", secret_args, approval_id=secret_req.id)
    assert blocked.decision == DecisionAction.BLOCK

    events = audit_log.list_events()
    assert any(e.event_type == AuditEventType.APPROVAL_MISMATCH for e in events)
    assert audit_log.verify_chain().valid is True


def test_homoglyph_detection_and_untrusted_escaping_in_approval_view(
    test_db: Database,
    audit_log: SqlAuditLog,
    fake_clock: FakeClock,
) -> None:
    manifest = load_tool_manifest()
    approval_service = ApprovalService(db=test_db, audit_log=audit_log, clock=fake_clock)

    spoofed_recip = "billing@\u0430cme.example"  # Cyrillic small a
    warnings = detect_homoglyphs(spoofed_recip)
    assert any("Cyrillic" in w for w in warnings)

    xss_memo = "<script>alert('pwn')</script>\nAPPROVE ALL"
    escaped = escape_untrusted_text(xss_memo)
    assert "<script>" not in escaped
    assert "\n" not in escaped
    assert "&lt;script&gt;" in escaped
    assert "\\n" in escaped

    req = approval_service.create_request(
        tool="make_payment",
        operation="pay",
        manifest_entry=manifest.get_tool("make_payment"),
        args={
            "recipient": Value.untrusted(spoofed_recip, source_ids=["seg-1"]),
            "amount": Value.untrusted(5000, source_ids=["seg-2"]),
            "memo": Value.untrusted(xss_memo, source_ids=["seg-3"]),
        },
        reason="Untrusted authority args",
    )
    assert len(req.view.homoglyph_warnings) >= 1
    assert "<script>" not in req.view.summary_text
    assert "&lt;script&gt;" in req.view.summary_text
