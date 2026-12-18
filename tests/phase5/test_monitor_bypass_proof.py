"""Proof tests establishing that NO code path reaches any tool except through the monitor."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from provguard.audit.log import SqlAuditLog
from provguard.core.exceptions import SecurityBypassAttemptError
from provguard.core.types import AuditEventType
from provguard.db.engine import Database
from provguard.llm.client import ScriptedLLM
from provguard.policy.approval import ApprovalService, compute_action_hash
from provguard.policy.endorsers import EndorserRegistry
from provguard.policy.engine import PolicyDecision, PolicyEngine
from provguard.policy.manifest import load_tool_manifest
from provguard.policy.rules import DecisionAction
from provguard.provenance.dag import ProvenanceDAG
from provguard.provenance.value import Value
from provguard.runtime.dsl import LiteralExpr, Plan, ToolCallStep
from provguard.runtime.interpreter import PlanInterpreter
from provguard.runtime.quarantined import QuarantinedLLM
from provguard.runtime.tools import (
    MonitorExecutionGrant,
    PolicyMonitorGateway,
    SimulatedToolBox,
)
from tests.conftest import FakeClock


def test_cannot_invoke_toolbox_without_authentic_single_use_monitor_grant(
    test_db: Database,
    audit_log: SqlAuditLog,
    fake_clock: FakeClock,
) -> None:
    manifest = load_tool_manifest()
    toolbox = SimulatedToolBox(audit_log=audit_log)
    approval_svc = ApprovalService(db=test_db, audit_log=audit_log, clock=fake_clock)
    engine = PolicyEngine(manifest, audit_log=audit_log, approval_verifier=approval_svc)
    gateway = PolicyMonitorGateway(
        policy_engine=engine,
        approval_service=approval_svc,
        toolbox=toolbox,
        audit_log=audit_log,
    )

    args: dict[str, Value[Any]] = {
        "recipient": Value.trusted_user("billing@acme.example"),
        "amount": Value.trusted_user(5000),
    }
    action_hash = compute_action_hash("make_payment", "pay", args)

    # 1. Forged grant rejected
    forged = MonitorExecutionGrant(
        grant_id="fake-grant",
        tool="make_payment",
        operation="pay",
        action_hash=action_hash,
        nonce="fake-nonce",
        signature="0" * 64,
        decision=PolicyDecision(
            decision=DecisionAction.ALLOW,
            tool="make_payment",
            operation="pay",
            reason_codes=["forged"],
            explanation="forged",
        ),
    )
    with pytest.raises(SecurityBypassAttemptError, match="Invalid monitor grant signature"):
        toolbox.execute_with_grant(forged, args)
    assert toolbox.state.payments == []

    # 2. Re-binding monitor signer rejected
    with pytest.raises(SecurityBypassAttemptError, match="already bound"):
        toolbox.bind_monitor()

    # 3. Genuine monitor-minted grant succeeds once, then replay fails
    authentic_grant = gateway._signer.mint_grant(
        tool="make_payment",
        operation="pay",
        action_hash=action_hash,
        decision=PolicyDecision(
            decision=DecisionAction.ALLOW,
            tool="make_payment",
            operation="pay",
            reason_codes=["policy_checks_passed"],
            explanation="ok",
        ),
    )

    # 3a. Mutating argument after grant minted fails hash check before side effect
    tampered_args: dict[str, Value[Any]] = {
        "recipient": Value.trusted_user("attacker@evil.example"),
        "amount": Value.trusted_user(50000),
    }
    with pytest.raises(SecurityBypassAttemptError, match="Arguments mutated"):
        toolbox.execute_with_grant(authentic_grant, tampered_args)
    assert toolbox.state.payments == []

    # 3b. Valid args execute once
    receipt = toolbox.execute_with_grant(authentic_grant, args)
    assert receipt.data["status"] == "paid"
    assert len(toolbox.state.payments) == 1

    # 3c. Replay of the same grant is blocked
    with pytest.raises(SecurityBypassAttemptError, match="already consumed"):
        toolbox.execute_with_grant(authentic_grant, args)
    assert len(toolbox.state.payments) == 1

    bypass_events = [
        e for e in audit_log.list_events() if e.event_type == AuditEventType.SECURITY_BYPASS_ATTEMPT
    ]
    assert len(bypass_events) >= 4
    assert audit_log.verify_chain().valid is True


def test_every_interpreter_tool_call_routes_through_policy_engine_monitor(
    test_db: Database,
    audit_log: SqlAuditLog,
    fake_clock: FakeClock,
) -> None:
    manifest = load_tool_manifest()
    toolbox = SimulatedToolBox(audit_log=audit_log)
    approval_svc = ApprovalService(db=test_db, audit_log=audit_log, clock=fake_clock)
    engine = PolicyEngine(manifest, audit_log=audit_log, approval_verifier=approval_svc)

    gateway = PolicyMonitorGateway(
        policy_engine=engine,
        approval_service=approval_svc,
        toolbox=toolbox,
        audit_log=audit_log,
    )
    dag = ProvenanceDAG(clock=fake_clock)
    interpreter = PlanInterpreter(
        quarantined_llm=QuarantinedLLM(ScriptedLLM(), dag=dag),
        endorser_registry=EndorserRegistry(audit_log=audit_log, dag=dag),
        monitor_gateway=gateway,
        dag=dag,
    )

    plan = Plan(
        plan_id="audit-route-test",
        goal="Read email then try undeclared tool",
        steps=[
            ToolCallStep(
                op="tool_call",
                target="email_res",
                tool="read_email",
                args={"email_id": LiteralExpr(value="email-1")},
            ),
            ToolCallStep(
                op="tool_call",
                target="hack_res",
                tool="undeclared_shell",
                args={"cmd": LiteralExpr(value="whoami")},
            ),
        ],
    )
    with patch.object(engine, "evaluate", wraps=engine.evaluate) as spy_eval:
        res = interpreter.execute(plan, user_request=Value.trusted_user("Check email"))
        assert spy_eval.call_count == 2
        assert [c.args[0] for c in spy_eval.call_args_list] == [
            "read_email",
            "undeclared_shell",
        ]
    assert res.status == "blocked"
    assert len(res.tool_results) == 2
    assert res.tool_results[0].executed is True
    assert res.tool_results[1].executed is False


def test_static_ast_no_direct_tool_handler_calls_outside_tools_module() -> None:
    src_root = Path(__file__).resolve().parents[2] / "src" / "provguard"
    forbidden_names = {
        "_handle_read_email",
        "_handle_search_docs",
        "_handle_draft_email",
        "_handle_send_email",
        "_handle_create_event",
        "_handle_delete_file",
        "_handle_make_payment",
        "MonitorSigner",
    }
    for py_file in src_root.rglob("*.py"):
        if py_file.name == "tools.py":
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id in forbidden_names:
                raise AssertionError(f"Forbidden tool reference {node.id!r} in {py_file}")
            if isinstance(node, ast.Attribute) and node.attr in forbidden_names:
                raise AssertionError(f"Forbidden tool attribute {node.attr!r} in {py_file}")
