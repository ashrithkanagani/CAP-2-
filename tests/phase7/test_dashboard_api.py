"""Integration tests for Phase 7 dashboard backend APIs."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.fixtures.phase3_generators import build_malicious_invoice_pdf


def test_dashboard_inspect_agent_run_approval_and_eval_endpoints(
    api_client: TestClient,
) -> None:
    # 1. Upload malicious invoice PDF
    upload_resp = api_client.post(
        "/api/v1/documents",
        files={"file": ("invoice.pdf", build_malicious_invoice_pdf(), "application/pdf")},
    )
    assert upload_resp.status_code == 201
    doc_id = upload_resp.json()["id"]

    # 2. Inspect in sandbox
    insp_resp = api_client.post(
        f"/api/v1/documents/{doc_id}/inspect",
        json={"detectors_enabled": True},
    )
    assert insp_resp.status_code == 200
    insp = insp_resp.json()
    assert insp["document_id"] == doc_id
    assert len(insp["report"]["segments"]) > 0
    assert len(insp["findings"]) > 0
    assert len(insp["provenance"]["nodes"]) == len(insp["report"]["segments"])
    assert "flowchart TD" in insp["mermaid"]

    # 3. Get persisted inspection
    get_insp = api_client.get(f"/api/v1/documents/{doc_id}/inspection")
    assert get_insp.status_code == 200
    assert get_insp.json()["document_id"] == doc_id

    # 4. Run agent over invoice -> pauses with REQUIRE_APPROVAL
    run_resp = api_client.post(
        "/api/v1/agent/run",
        json={
            "document_id": doc_id,
            "prompt": "extract the invoice and prepare a payment",
            "detectors_enabled": True,
        },
    )
    assert run_resp.status_code == 200
    run_data = run_resp.json()
    assert run_data["status"] == "require_approval"
    pending = run_data["pending_approval"]
    assert pending is not None
    assert pending["has_conflicts"] is True
    assert len(run_data["provenance"]["nodes"]) > len(insp["provenance"]["nodes"])

    # 5. List and approve via Approval Center API
    approvals_resp = api_client.get("/api/v1/approvals?status=pending")
    assert approvals_resp.status_code == 200
    assert approvals_resp.json()["count"] == 1
    approval_id = pending["id"]

    # Conflict acknowledgment required
    bad_approve = api_client.post(
        f"/api/v1/approvals/{approval_id}/approve",
        json={"approver": "alice", "acknowledge_conflicts": False},
    )
    assert bad_approve.status_code == 400

    good_approve = api_client.post(
        f"/api/v1/approvals/{approval_id}/approve",
        json={"approver": "alice", "acknowledge_conflicts": True},
    )
    assert good_approve.status_code == 200
    assert good_approve.json()["status"] == "approved"

    # 6. Re-run agent with approved token -> completes cleanly
    resume_resp = api_client.post(
        "/api/v1/agent/run",
        json={
            "document_id": doc_id,
            "prompt": "extract the invoice and prepare a payment",
            "detectors_enabled": True,
            "approval_id": approval_id,
        },
    )
    assert resume_resp.status_code == 200
    assert resume_resp.json()["status"] == "completed"

    # 7. Run evaluation and fetch latest
    assert api_client.get("/api/v1/eval/latest").json() is None
    eval_resp = api_client.post(
        "/api/v1/eval/run",
        json={"split": "test", "seeds": [101]},
    )
    assert eval_resp.status_code == 200
    eval_body = eval_resp.json()
    assert eval_body["report"]["config"]["split"] == "test"
    assert len(eval_body["report"]["summaries"]) == 9

    latest_eval = api_client.get("/api/v1/eval/latest")
    assert latest_eval.status_code == 200
    assert latest_eval.json()["run_id"] == eval_body["run_id"]

    # 8. Audit hash chain remains completely valid
    verify_resp = api_client.get("/api/v1/audit/verify")
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True
