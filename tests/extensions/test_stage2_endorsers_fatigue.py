"""Stage 2 tests: signed policy packs, deterministic endorsers, and low-fatigue approvals."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import given, settings
from hypothesis import strategies as st

from provguard.audit.log import SqlAuditLog
from provguard.core.exceptions import ApprovalError, PolicyViolationError
from provguard.core.types import AuditEventType
from provguard.db.engine import Database
from provguard.policy.approval import (
    ApprovalService,
    BatchApprovalItemSpec,
    RiskTier,
    StandingApprovalService,
    compute_action_hash,
)
from provguard.policy.endorsers import EndorsementContext, EndorserRegistry
from provguard.policy.engine import PolicyEngine
from provguard.policy.manifest import load_tool_manifest
from provguard.policy.packs import (
    PolicyPack,
    load_policy_pack,
    sign_policy_pack_payload,
    verify_iban_mod97,
)
from provguard.policy.rules import DecisionAction
from provguard.provenance.labels import (
    DISQUALIFYING_ENDORSEMENT_FLAGS,
    IntegrityKind,
    Label,
    RepresentationFlag,
)
from provguard.provenance.value import Value
from provguard.runtime.tools import PolicyMonitorGateway, SimulatedToolBox

_VALID_DE_IBAN = "DE89370400440532013000"
_OTHER_VALID_GB_IBAN = "GB29NWBK60161331926819"
_INVALID_DE_IBAN = "DE89370400440532013001"


class _MutableClock:
    def __init__(self, current: datetime) -> None:
        self._current = current

    def now(self) -> datetime:
        return self._current

    def advance(self, delta: timedelta) -> None:
        self._current = self._current + delta


def _sample_pack_dict() -> dict[str, object]:
    return {
        "pack_id": "enterprise-ap-pack",
        "version": "2.0.0",
        "description": "Accounts payable deterministic validation policy pack",
        "contacts": {
            "alice@corp.example": ["alice.billing@corp.example"],
            "vendor@acme.example": ["ap@acme-suppliers.example"],
        },
        "plus_addressing_allowed": True,
        "allowed_domains": ["corp.example", "acme.co.uk"],
        "purchase_orders": {"PO-1042": 5000.0},
        "three_way_records": {
            "PO-3WAY": {
                "po_id": "PO-3WAY",
                "po_amount": 12000.0,
                "invoice_amount": 12050.0,
                "receipt_amount": 12000.0,
                "currency": "INR",
            }
        },
        "amount_tolerances": {
            "INR": {"abs_tolerance": 100.0, "pct_tolerance": 0.02},
            "USD": {"abs_tolerance": 10.0, "pct_tolerance": 0.01},
        },
        "vendor_registry": {
            "v_acme": {
                "vendor_id": "v_acme",
                "canonical_name": "Acme Supplies Pvt Ltd",
                "aliases": ["Acme Corp", "ACME"],
                "ibans": [_VALID_DE_IBAN],
                "upis": ["acme@okaxis"],
                "domains": ["acme.co.uk"],
            }
        },
        "allowed_currencies": ["INR", "USD", "EUR"],
        "max_past_days": 180,
        "max_future_days": 30,
        "max_recipients": 3,
    }


def test_signed_policy_pack_verification_and_tamper_rejection(tmp_path: Path) -> None:
    db = Database(f"sqlite:///{tmp_path / 'pack.db'}")
    db.create_schema()
    clock = _MutableClock(datetime(2026, 6, 15, 12, 0, tzinfo=UTC))
    audit = SqlAuditLog(db, clock)

    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    payload = _sample_pack_dict()
    sig_hex = sign_policy_pack_payload(dict(payload), priv_pem)
    signed_yaml = yaml.safe_dump({**payload, "signature_hex": sig_hex})

    loaded = load_policy_pack(
        signed_yaml,
        public_key_pem=pub_pem,
        strict_signed=True,
        audit_log=audit,
    )
    assert loaded.signature_verified is True
    assert len(loaded.digest_sha256) == 64

    events = [e for e in audit.list_events() if e.event_type == AuditEventType.POLICY_PACK_LOADED]
    assert len(events) == 1
    assert events[0].payload["digest_sha256"] == loaded.digest_sha256

    tampered = _sample_pack_dict()
    tampered["purchase_orders"] = {"PO-1042": 999999.0}
    tampered_yaml = yaml.safe_dump({**tampered, "signature_hex": sig_hex})
    with pytest.raises(PolicyViolationError, match="signature verification"):
        load_policy_pack(tampered_yaml, public_key_pem=pub_pem, strict_signed=True)

    unsigned_yaml = yaml.safe_dump(_sample_pack_dict())
    with pytest.raises(PolicyViolationError, match="unsigned"):
        load_policy_pack(unsigned_yaml, public_key_pem=pub_pem, strict_signed=True)

    with pytest.raises(PolicyViolationError):
        load_policy_pack(unsigned_yaml, source_label=Label.untrusted(["bad-doc"]))

    with pytest.raises(PolicyViolationError):
        PolicyPack(pack_id="bad", version="1", source_label=Label.untrusted(["bad"]))


def test_enterprise_endorsers_validation_and_anti_spoofing(tmp_path: Path) -> None:
    now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)
    loaded = load_policy_pack(yaml.safe_dump(_sample_pack_dict()))
    ctx = EndorsementContext(
        loaded_pack=loaded,
        currency="INR",
        reference_time=now,
    )
    registry = EndorserRegistry()

    # vendor_registry_matcher: matching vendor + registered valid IBAN passes
    v_ok = Value.untrusted({"vendor": "Acme Corp", "iban": _VALID_DE_IBAN}, ["s1"])
    out_v_ok = registry.run("vendor_registry_matcher", v_ok, context=ctx)
    assert out_v_ok.endorsed is True
    assert out_v_ok.pack_digest == loaded.digest_sha256

    # name matches but IBAN belongs to another account -> rejected
    v_bad_iban = Value.untrusted({"vendor": "Acme Corp", "iban": _OTHER_VALID_GB_IBAN}, ["s2"])
    assert registry.run("vendor_registry_matcher", v_bad_iban, context=ctx).endorsed is False

    # name matches but bad checksum IBAN -> rejected
    v_bad_chk = Value.untrusted({"vendor": "Acme Corp", "iban": _INVALID_DE_IBAN}, ["s3"])
    assert registry.run("vendor_registry_matcher", v_bad_chk, context=ctx).endorsed is False

    # name only without account when account is registered -> rejected
    v_name_only = Value.untrusted("Acme Corp", ["s4"])
    assert registry.run("vendor_registry_matcher", v_name_only, context=ctx).endorsed is False

    # po_amount_matcher: 3-way match within INR tolerance + exact PO
    ctx_3w = EndorsementContext(loaded_pack=loaded, currency="INR", po_reference="PO-3WAY")
    assert registry.run(
        "po_amount_matcher", Value.untrusted("12,050", ["s5"]), context=ctx_3w
    ).endorsed
    assert (
        registry.run(
            "po_amount_matcher", Value.untrusted("13,500", ["s6"]), context=ctx_3w
        ).endorsed
        is False
    )

    # domain_allowlist: eTLD+1 passes; homoglyph lookalike rejected
    assert registry.run(
        "domain_allowlist", Value.untrusted("https://ap.acme.co.uk/pay", ["s7"]), context=ctx
    ).endorsed
    spoof_dom = registry.run(
        "domain_allowlist",
        Value.untrusted("https://c\u043erp.example/pay", ["s8"]),
        context=ctx,
    )
    assert spoof_dom.endorsed is False
    assert "lookalike_domain_rejected" in spoof_dom.reason

    # contacts_allowlist: display name + plus addressing + alias normalization
    norm_c = Value.untrusted("Alice <Alice.Billing+inv42@CORP.EXAMPLE>", ["s9"])
    assert registry.run("contacts_allowlist", norm_c, context=ctx).endorsed is True

    # iban_checksum, currency_whitelist, date_window_matcher, recipient_count_limit
    ok_mod, _, _ = verify_iban_mod97(_VALID_DE_IBAN)
    assert ok_mod is True
    assert registry.run(
        "iban_checksum", Value.untrusted(_VALID_DE_IBAN, ["s10"]), context=ctx
    ).endorsed
    assert not registry.run(
        "iban_checksum", Value.untrusted(_INVALID_DE_IBAN, ["s11"]), context=ctx
    ).endorsed
    assert registry.run("currency_whitelist", Value.untrusted("inr", ["s12"]), context=ctx).endorsed
    assert not registry.run(
        "currency_whitelist", Value.untrusted("BTC", ["s13"]), context=ctx
    ).endorsed
    assert registry.run(
        "date_window_matcher", Value.untrusted("2026-06-01", ["s14"]), context=ctx
    ).endorsed
    assert not registry.run(
        "date_window_matcher", Value.untrusted("2020-01-01", ["s15"]), context=ctx
    ).endorsed
    assert registry.run(
        "recipient_count_limit", Value.untrusted(["a@x", "b@y"], ["s16"]), context=ctx
    ).endorsed
    assert not registry.run(
        "recipient_count_limit", Value.untrusted(["a", "b", "c", "d"], ["s17"]), context=ctx
    ).endorsed


@given(
    flag=st.sampled_from(sorted(DISQUALIFYING_ENDORSEMENT_FLAGS, key=lambda f: f.value)),
    endorser_id=st.sampled_from(
        [
            "contacts_allowlist",
            "po_amount_matcher",
            "domain_allowlist",
            "vendor_registry_matcher",
            "date_window_matcher",
            "currency_whitelist",
            "iban_checksum",
            "recipient_count_limit",
        ]
    ),
)
@settings(max_examples=80)
def test_property_no_endorser_can_endorse_flagged_value(
    flag: RepresentationFlag, endorser_id: str
) -> None:
    loaded = load_policy_pack(yaml.safe_dump(_sample_pack_dict()))
    ctx = EndorsementContext(
        loaded_pack=loaded,
        currency="INR",
        reference_time=datetime(2026, 6, 15, 12, 0, tzinfo=UTC),
    )
    registry = EndorserRegistry()
    # Even when the raw payload matches every allowlist/checksum, the flag forbids endorsement.
    payloads: dict[str, object] = {
        "contacts_allowlist": "alice@corp.example",
        "po_amount_matcher": 5000.0,
        "domain_allowlist": "https://corp.example/ok",
        "vendor_registry_matcher": {"vendor": "Acme Corp", "iban": _VALID_DE_IBAN},
        "date_window_matcher": "2026-06-10",
        "currency_whitelist": "USD",
        "iban_checksum": _VALID_DE_IBAN,
        "recipient_count_limit": ["alice@corp.example"],
    }
    val = Value.untrusted(payloads[endorser_id], ["seg-flagged"], representation_flags=(flag,))
    outcome = registry.run(endorser_id, val, context=ctx)
    assert outcome.endorsed is False
    assert outcome.value.label.integrity.kind != IntegrityKind.ENDORSED


def test_tiered_batch_and_standing_approvals(tmp_path: Path) -> None:
    db = Database(f"sqlite:///{tmp_path / 'fatigue.db'}")
    db.create_schema()
    now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)
    clock = _MutableClock(now)
    audit = SqlAuditLog(db, clock)
    manifest = load_tool_manifest(Path("manifests/tools.yaml"))
    approval_svc = ApprovalService(db=db, audit_log=audit, clock=clock)
    standing_svc = StandingApprovalService(
        db=db, audit_log=audit, clock=clock, signing_key=b"test-signing-key-32-bytes-long!!"
    )
    engine = PolicyEngine(
        manifest,
        audit_log=audit,
        approval_verifier=approval_svc,
        standing_approval_verifier=standing_svc,
    )
    toolbox = SimulatedToolBox()
    gateway = PolicyMonitorGateway(
        policy_engine=engine,
        approval_service=approval_svc,
        toolbox=toolbox,
        audit_log=audit,
    )

    # Tier 3 typed confirmation required for high-risk / conflicting actions when enforced
    req_tier3 = approval_svc.create_request(
        tool="make_payment",
        operation=manifest.get_tool("make_payment").operation,
        manifest_entry=manifest.get_tool("make_payment"),
        args={
            "recipient": Value.untrusted("vendor@new.example", ["s1"]),
            "amount": Value.trusted_user(30000.0),
            "memo": Value.trusted_user("big invoice"),
        },
        reason="high amount",
    )
    assert req_tier3.risk_tier == int(RiskTier.TIER_3_TYPED_CONFIRM)
    assert req_tier3.view.requires_typed_confirmation is True
    assert req_tier3.view.typed_confirmation_phrase is not None

    with pytest.raises(ApprovalError, match="typed confirmation"):
        approval_svc.approve(
            req_tier3.id,
            approver="cfo",
            typed_confirmation="wrong phrase",
            enforce_typed_confirmation=True,
        )
    approval_svc.approve(
        req_tier3.id,
        approver="cfo",
        typed_confirmation=req_tier3.view.typed_confirmation_phrase,
        enforce_typed_confirmation=True,
    )

    # Batch approvals bind independent SHA-256 per item
    batch_items = [
        BatchApprovalItemSpec(
            tool="make_payment",
            operation="execute_payment",
            manifest_entry=manifest.get_tool("make_payment"),
            args={
                "recipient": Value.untrusted(f"vendor{i}@x.example", [f"s{i}"]),
                "amount": Value.trusted_user(100.0 + i),
                "memo": Value.trusted_user("batch"),
            },
            reason="batch test",
        )
        for i in range(2)
    ]
    batch = approval_svc.create_batch_requests(batch_items, actor="tester")
    assert len(batch.items) == 2
    assert batch.items[0].action_hash != batch.items[1].action_hash

    wrong_hashes = {k: "0" * 64 for k in batch.item_hashes}
    with pytest.raises(ApprovalError, match="per-item action_hash"):
        approval_svc.approve_batch(
            batch.batch_id, expected_item_hashes=wrong_hashes, approver="cfo"
        )
    approved_batch = approval_svc.approve_batch(
        batch.batch_id, expected_item_hashes=batch.item_hashes, approver="cfo"
    )
    assert len(approved_batch) == 2
    assert (
        compute_action_hash(
            "make_payment",
            "execute_payment",
            batch_items[0].args,
        )
        == batch.items[0].action_hash
    )

    # Standing approval: allows non-flagged matching vendor within amount cap & expiry
    standing = standing_svc.create_standing_approval(
        tool="make_payment",
        vendor="vendor@standing.example",
        max_amount=1000.0,
        currency="USD",
        expires_at=now + timedelta(days=30),
        created_by="cfo",
    )
    ok_res = gateway.invoke(
        "make_payment",
        {
            "recipient": Value.untrusted("vendor@standing.example", ["clean-seg"]),
            "amount": Value.trusted_user(500.0),
            "memo": Value.trusted_user("standing"),
        },
        actor="agent",
    )
    assert ok_res.executed is True
    assert ok_res.decision.decision == DecisionAction.ALLOW

    # Exceeding amount cap falls back to REQUIRE_APPROVAL
    over_cap = gateway.invoke(
        "make_payment",
        {
            "recipient": Value.untrusted("vendor@standing.example", ["clean-seg"]),
            "amount": Value.trusted_user(1500.0),
            "memo": Value.trusted_user("over cap"),
        },
        actor="agent",
    )
    assert over_cap.executed is False
    assert over_cap.decision.decision == DecisionAction.REQUIRE_APPROVAL

    # Flagged value NEVER uses standing approval
    flagged_res = gateway.invoke(
        "make_payment",
        {
            "recipient": Value.untrusted(
                "vendor@standing.example",
                ["hidden-seg"],
                representation_flags=(RepresentationFlag.HIDDEN,),
            ),
            "amount": Value.trusted_user(200.0),
            "memo": Value.trusted_user("flagged"),
        },
        actor="agent",
    )
    assert flagged_res.executed is False
    assert flagged_res.decision.decision == DecisionAction.REQUIRE_APPROVAL
    assert standing.id in {
        e.payload.get("standing_id")
        for e in audit.list_events()
        if e.event_type == AuditEventType.STANDING_APPROVAL_MATCHED
    }
    # Expired rule does not match
    clock.advance(timedelta(days=31))
    expired_res = gateway.invoke(
        "make_payment",
        {
            "recipient": Value.untrusted("vendor@standing.example", ["clean-seg"]),
            "amount": Value.trusted_user(200.0),
            "memo": Value.trusted_user("expired"),
        },
        actor="agent",
    )
    assert expired_res.executed is False
    assert audit.verify_chain().valid is True
