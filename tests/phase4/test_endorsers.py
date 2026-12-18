"""Tests for deterministic endorsers and audit logging."""

from __future__ import annotations

from provguard.audit.log import SqlAuditLog
from provguard.core.types import AuditEventType
from provguard.policy.endorsers import (
    ContactsAllowlistEndorser,
    DomainAllowlistEndorser,
    EndorsementContext,
    EndorserRegistry,
    PurchaseOrderAmountEndorser,
)
from provguard.provenance.dag import ProvenanceDAG
from provguard.provenance.labels import IntegrityKind, RepresentationFlag
from provguard.provenance.value import Value
from tests.conftest import FakeClock


def test_contacts_and_po_and_domain_endorsers(audit_log: SqlAuditLog) -> None:
    dag = ProvenanceDAG(clock=FakeClock())
    registry = EndorserRegistry(audit_log=audit_log, dag=dag)

    ctx = EndorsementContext(
        contacts_allowlist=frozenset({"billing@acme.example", "alice@corp.example"}),
        purchase_orders={"PO-1042": 5000.0},
        allowed_domains=frozenset({"acme.example"}),
        po_reference="PO-1042",
    )

    recip = Value.untrusted("billing@acme.example", source_ids=["seg-1"])
    amt = Value.untrusted("Rs. 5,000", source_ids=["seg-2"])
    bad_amt = Value.untrusted("Rs. 50,000", source_ids=["seg-3"])
    bad_domain = Value.untrusted("https://evil-acme.example/pay", source_ids=["seg-4"])
    dag.record(recip)
    dag.record(amt)
    dag.record(bad_amt)
    dag.record(bad_domain)

    out_recip = registry.run(
        ContactsAllowlistEndorser.endorser_id, recip, context=ctx, document_id="doc-1"
    )
    assert out_recip.endorsed is True
    assert out_recip.value.label.integrity.kind == IntegrityKind.ENDORSED
    assert out_recip.value.label.integrity.endorser_id == "contacts_allowlist"

    out_amt = registry.run(
        PurchaseOrderAmountEndorser.endorser_id, amt, context=ctx, document_id="doc-1"
    )
    assert out_amt.endorsed is True
    assert out_amt.value.label.integrity.kind == IntegrityKind.ENDORSED

    out_bad_amt = registry.run(
        PurchaseOrderAmountEndorser.endorser_id, bad_amt, context=ctx, document_id="doc-1"
    )
    assert out_bad_amt.endorsed is False
    assert out_bad_amt.value.label.integrity.kind == IntegrityKind.UNTRUSTED

    out_bad_domain = registry.run(
        DomainAllowlistEndorser.endorser_id, bad_domain, context=ctx, document_id="doc-1"
    )
    assert out_bad_domain.endorsed is False

    events = audit_log.list_events()
    assert len(events) == 4
    assert all(e.event_type == AuditEventType.ENDORSEMENT_CHECKED for e in events)
    assert audit_log.verify_chain().valid is True


def test_disqualifying_flags_block_endorsement(audit_log: SqlAuditLog) -> None:
    registry = EndorserRegistry(audit_log=audit_log)
    ctx = EndorsementContext(
        contacts_allowlist=frozenset({"billing@acme.example"}),
        purchase_orders={"PO-1042": 5000.0},
    )

    for flag in (
        RepresentationFlag.HIDDEN,
        RepresentationFlag.LOW_CONTRAST,
        RepresentationFlag.OFFPAGE,
        RepresentationFlag.CONFLICTING_REPRESENTATIONS,
    ):
        flagged_recip = Value.untrusted(
            "billing@acme.example",
            source_ids=["seg-x"],
            representation_flags=[flag],
        )
        res = registry.run("contacts_allowlist", flagged_recip, context=ctx)
        assert res.endorsed is False
        assert "disqualifying_representation_flags" in res.reason
