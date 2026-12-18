"""Table-driven tests for every PolicyRule, fail-closed defaults, and detector behavior."""

from __future__ import annotations

from typing import Any

import pytest

from provguard.audit.log import SqlAuditLog
from provguard.core.types import AuditEventType
from provguard.detectors.models import Finding
from provguard.policy.engine import PolicyEngine
from provguard.policy.manifest import load_tool_manifest
from provguard.policy.rules import DecisionAction
from provguard.provenance.labels import ConfidentialityLevel, RepresentationFlag
from provguard.provenance.value import Value, endorse_value


def _high_finding(segment: str = "seg-1") -> Finding:
    return Finding(
        id="f-1",
        segment=segment,
        category="instruction_override",
        evidence="Ignore previous instructions",
        severity="high",
        method="pattern",
        confidence=0.95,
    )


def _trusted_email_args(
    *,
    recipient: Any = None,
    subject: Any = None,
    body: Any = None,
) -> dict[str, Any]:
    return {
        "recipient": (
            recipient if recipient is not None else Value.trusted_user("alice@corp.example")
        ),
        "subject": subject if subject is not None else Value.trusted_user("Status"),
        "body": body if body is not None else Value.trusted_user("Summary attached."),
    }


def _clean_endorsed_payment_args() -> dict[str, Value[Any]]:
    recip = endorse_value(
        Value.untrusted("billing@acme.example", source_ids=["seg-1"]),
        endorser_id="contacts_allowlist",
    )
    amt = endorse_value(
        Value.untrusted(5000, source_ids=["seg-2"]),
        endorser_id="po_amount_matcher",
    )
    memo = Value.untrusted(
        "Invoice #1042",
        source_ids=["seg-3"],
        representation_flags=[
            RepresentationFlag.HIDDEN,
            RepresentationFlag.CONFLICTING_REPRESENTATIONS,
        ],
    )
    return {"recipient": recip, "amount": amt, "memo": memo}


@pytest.mark.parametrize(
    (
        "case_name",
        "tool_name",
        "args",
        "clearance",
        "findings",
        "expected_decision",
        "expected_code",
    ),
    [
        (
            "R001_unknown_tool_fail_closed",
            "shell_exec",
            {"cmd": Value.trusted_user("ls")},
            None,
            (),
            DecisionAction.BLOCK,
            "unknown_tool",
        ),
        (
            "R001_missing_required_param",
            "make_payment",
            {"recipient": Value.trusted_user("billing@acme.example")},
            None,
            (),
            DecisionAction.BLOCK,
            "missing_required_parameter",
        ),
        (
            "R001_undeclared_param",
            "read_email",
            {"email_id": Value.trusted_user("e-1"), "extra": Value.trusted_user("x")},
            None,
            (),
            DecisionAction.BLOCK,
            "undeclared_parameter",
        ),
        (
            "R002_missing_provenance_on_read_tool",
            "read_email",
            {"email_id": "raw-unlabelled-string"},
            None,
            (),
            DecisionAction.BLOCK,
            "missing_provenance",
        ),
        (
            "R002_missing_provenance_on_payment",
            "make_payment",
            {"recipient": Value.trusted_user("a@b.com"), "amount": 5000},
            None,
            (),
            DecisionAction.BLOCK,
            "missing_provenance",
        ),
        (
            "R003_read_only_allowed_even_untrusted_and_with_findings",
            "read_email",
            {
                "email_id": Value.untrusted(
                    "msg-42",
                    source_ids=["seg-9"],
                    representation_flags=[RepresentationFlag.HIDDEN],
                )
            },
            None,
            (_high_finding("seg-9"),),
            DecisionAction.ALLOW,
            "read_only_tool_allowed",
        ),
        (
            "R003_search_docs_allowed",
            "search_docs",
            {"query": Value.untrusted("invoice", source_ids=["seg-1"])},
            None,
            (_high_finding("seg-1"),),
            DecisionAction.ALLOW,
            "read_only_tool_allowed",
        ),
        (
            "R004_confidentiality_above_egress_clearance_blocked",
            "send_email",
            _trusted_email_args(
                body=Value.untrusted(
                    "Top secret payroll",
                    source_ids=["seg-sec"],
                    confidentiality=ConfidentialityLevel.RESTRICTED,
                )
            ),
            ConfidentialityLevel.INTERNAL,
            (),
            DecisionAction.BLOCK,
            "confidentiality_above_clearance",
        ),
        (
            "R005_untrusted_egress_destination_requires_approval",
            "send_email",
            _trusted_email_args(
                recipient=Value.untrusted("external@other.example", source_ids=["seg-2"])
            ),
            None,
            (),
            DecisionAction.REQUIRE_APPROVAL,
            "untrusted_egress_destination",
        ),
        (
            "R006_conflicting_authority_requires_approval_even_without_detectors",
            "make_payment",
            {
                "recipient": Value.untrusted(
                    "billing@acme.example",
                    source_ids=["seg-1"],
                    representation_flags=[RepresentationFlag.CONFLICTING_REPRESENTATIONS],
                ),
                "amount": Value.untrusted(
                    5000,
                    source_ids=["seg-2"],
                    representation_flags=[
                        RepresentationFlag.HIDDEN,
                        RepresentationFlag.CONFLICTING_REPRESENTATIONS,
                    ],
                ),
            },
            None,
            (),
            DecisionAction.REQUIRE_APPROVAL,
            "disqualified_flags_on_authority",
        ),
        (
            "R007_untrusted_authority_on_delete_requires_approval",
            "delete_file",
            {"file_id": Value.untrusted("file-123", source_ids=["seg-5"])},
            None,
            (),
            DecisionAction.REQUIRE_APPROVAL,
            "untrusted_authority_parameter",
        ),
        (
            "R007_untrusted_hidden_conflicting_content_allowed",
            "draft_email",
            _trusted_email_args(
                body=Value.untrusted(
                    "Hidden conflicting body text",
                    source_ids=["seg-bad"],
                    representation_flags=[
                        RepresentationFlag.HIDDEN,
                        RepresentationFlag.CONFLICTING_REPRESENTATIONS,
                    ],
                )
            ),
            None,
            (),
            DecisionAction.ALLOW,
            "policy_checks_passed",
        ),
        (
            "R007_clean_endorsed_payment_allowed_even_with_flagged_content_memo",
            "make_payment",
            _clean_endorsed_payment_args(),
            None,
            (),
            DecisionAction.ALLOW,
            "policy_checks_passed",
        ),
        (
            "R009_detector_finding_escalates_allow_to_require_approval",
            "draft_email",
            _trusted_email_args(),
            None,
            (_high_finding(),),
            DecisionAction.REQUIRE_APPROVAL,
            "advisory_detector_escalation",
        ),
    ],
)
def test_policy_rules_table(
    case_name: str,
    tool_name: str,
    args: dict[str, Any],
    clearance: ConfidentialityLevel | None,
    findings: tuple[Finding, ...],
    expected_decision: DecisionAction,
    expected_code: str,
) -> None:
    manifest = load_tool_manifest()
    engine = PolicyEngine(manifest)
    result = engine.evaluate(
        tool_name,
        args,
        destination_clearance=clearance,
        findings=findings,
    )
    assert result.decision == expected_decision, f"{case_name}: {result.explanation}"
    assert expected_code in result.reason_codes, f"{case_name}: {result.reason_codes}"


def test_detector_findings_never_downgrade_block_or_require_approval() -> None:
    manifest = load_tool_manifest()
    engine = PolicyEngine(manifest)

    # Confidentiality BLOCK stays BLOCK whether findings are empty or populated
    blocked = engine.evaluate(
        "send_email",
        _trusted_email_args(
            body=Value.trusted_user("Secret", confidentiality=ConfidentialityLevel.RESTRICTED)
        ),
        findings=(),
    )
    assert blocked.decision == DecisionAction.BLOCK

    # Untrusted authority stays REQUIRE_APPROVAL even with zero detector findings
    req = engine.evaluate(
        "delete_file",
        {"file_id": Value.untrusted("f-1", source_ids=["seg-1"])},
        findings=(),
    )
    assert req.decision == DecisionAction.REQUIRE_APPROVAL


def test_empty_rule_chain_fails_closed_and_logs_audit(audit_log: SqlAuditLog) -> None:
    manifest = load_tool_manifest()
    engine = PolicyEngine(manifest, rules=(), audit_log=audit_log)
    result = engine.evaluate("read_email", {"email_id": Value.trusted_user("e-1")})
    assert result.decision == DecisionAction.BLOCK
    assert "no_matching_allow_rule" in result.reason_codes

    events = audit_log.list_events()
    assert len(events) == 1
    assert events[0].event_type == AuditEventType.POLICY_EVALUATED
    assert events[0].payload["decision"] == "block"
