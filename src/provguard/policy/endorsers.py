"""Deterministic validators (endorsers) that upgrade untrusted values and log every check."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from email.utils import parseaddr
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field

from provguard.core.protocols import AuditLogProtocol
from provguard.core.types import AuditEventType
from provguard.policy.packs import (
    AmountTolerance,
    LoadedPolicyPack,
    PolicyPack,
    ThreeWayRecord,
    VendorMasterRecord,
    confusable_skeleton,
    etld_plus_one,
    normalize_domain_unicode,
    verify_iban_mod97,
)
from provguard.provenance.dag import ProvenanceDAG
from provguard.provenance.labels import PerceptualStatus
from provguard.provenance.parsers import AmountParser, DateParser
from provguard.provenance.value import Value, endorse_value, require_labelled

_AMOUNT_PARSER = AmountParser()
_DATE_PARSER = DateParser()


class EndorsementContext(BaseModel):
    """Trusted reference state consulted by deterministic endorsers."""

    model_config = ConfigDict(frozen=True)

    contacts_allowlist: frozenset[str] = frozenset()
    purchase_orders: dict[str, float] = Field(default_factory=dict)
    allowed_domains: frozenset[str] = frozenset()
    po_reference: str | None = None
    currency: str = "USD"
    loaded_pack: LoadedPolicyPack | None = None
    vendor_registry: dict[str, VendorMasterRecord] = Field(default_factory=dict)
    three_way_records: dict[str, ThreeWayRecord] = Field(default_factory=dict)
    amount_tolerances: dict[str, AmountTolerance] = Field(default_factory=dict)
    contact_aliases: dict[str, str] = Field(default_factory=dict)
    plus_addressing_allowed: bool = True
    currency_whitelist: frozenset[str] = frozenset()
    recipient_limit: int | None = None
    reference_time: datetime | None = None
    max_past_days: int = Field(default=365, ge=0)
    max_future_days: int = Field(default=90, ge=0)

    def effective_pack(self) -> PolicyPack | None:
        """Return PolicyPack only if its source_label is strictly trusted."""
        if self.loaded_pack is None:
            return None
        lbl = self.loaded_pack.pack.source_label
        if not lbl.integrity.is_trusted or lbl.has_disqualifying_flags:
            return None
        return self.loaded_pack.pack

    def pack_digest(self) -> str | None:
        """Return the SHA-256 digest of any loaded trusted policy pack."""
        return self.loaded_pack.digest_sha256 if self.loaded_pack is not None else None


class EndorsementOutcome(BaseModel):
    """Result of running a deterministic endorser on a labelled Value[T]."""

    model_config = ConfigDict(frozen=True)

    endorsed: bool
    endorser_id: str
    value: Value[Any]
    reason: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    pack_digest: str | None = None
    influence_reset: bool = False
    influence_reset_bits: int = 0


EndorsementResult = EndorsementOutcome


class EndorserProtocol(Protocol):
    """Protocol for deterministic value endorsers."""

    endorser_id: str

    def validate_and_endorse(
        self,
        value: Value[Any],
        *,
        context: EndorsementContext,
    ) -> EndorsementOutcome:
        """Deterministically validate value against trusted context and upgrade integrity."""
        ...


def _precheck_value(
    value: Value[Any],
    endorser_id: str,
    *,
    context: EndorsementContext,
    require_grounded: bool = False,
) -> tuple[Value[Any], EndorsementOutcome | None]:
    labelled = require_labelled(value)
    pack_digest = context.pack_digest()
    if context.loaded_pack is not None and context.effective_pack() is None:
        return labelled, EndorsementOutcome(
            endorsed=False,
            endorser_id=endorser_id,
            value=labelled,
            reason="untrusted_policy_pack_rejected",
            pack_digest=pack_digest,
        )
    if labelled.label.has_disqualifying_flags:
        flags = sorted(f.value for f in labelled.label.representation_flags)
        return labelled, EndorsementOutcome(
            endorsed=False,
            endorser_id=endorser_id,
            value=labelled,
            reason=f"disqualifying_representation_flags:{','.join(flags)}",
            evidence={"disqualifying_flags": flags},
            pack_digest=pack_digest,
        )
    if labelled.label.is_ungrounded or (
        require_grounded
        and not labelled.label.integrity.is_trusted
        and not labelled.label.influence
    ):
        return labelled, EndorsementOutcome(
            endorsed=False,
            endorser_id=endorser_id,
            value=labelled,
            reason="ungrounded_value_not_endorsable",
            pack_digest=pack_digest,
        )
    if labelled.label.integrity.is_trusted:
        return labelled, EndorsementOutcome(
            endorsed=True,
            endorser_id=endorser_id,
            value=labelled,
            reason="already_trusted",
            pack_digest=pack_digest,
        )
    return labelled, None


def _parse_amount(raw: Any) -> Decimal | None:
    return _AMOUNT_PARSER.parse(raw)


def _normalize_email(raw: str, *, strip_plus: bool = True) -> tuple[str, bool]:
    """Extract normalized email (casefold, strip display name, optional +tag removal).

    Returns (normalized_email, has_non_ascii_or_lookalike).
    """
    _, parsed = parseaddr(raw.strip())
    addr = (parsed or raw.strip()).strip()
    nfkc = unicodedata.normalize("NFKC", addr)
    has_non_ascii = any(ord(ch) > 127 for ch in nfkc)
    lowered = nfkc.casefold()
    if "@" not in lowered:
        return lowered, has_non_ascii
    local, domain = lowered.rsplit("@", 1)
    if strip_plus and "+" in local:
        local = local.split("+", 1)[0]
    ascii_dom, _, dom_idn = normalize_domain_unicode(domain)
    return f"{local}@{ascii_dom or domain}", has_non_ascii or dom_idn


def _normalize_vendor_name(raw: str) -> str:
    nfkc = unicodedata.normalize("NFKC", raw).casefold().strip()
    cleaned = re.sub(r"[^a-z0-9]+", " ", nfkc).strip()
    return cleaned


def _within_tolerance(
    actual: Decimal,
    expected: Decimal,
    tolerance: AmountTolerance | None,
) -> tuple[bool, Decimal]:
    diff = abs(actual - expected)
    if diff < Decimal("0.000001"):
        return True, Decimal("0")
    if tolerance is None:
        return False, diff
    abs_tol = Decimal(str(tolerance.abs_tolerance))
    pct_tol = abs(expected) * Decimal(str(tolerance.pct_tolerance))
    allowed = max(abs_tol, pct_tol)
    return diff <= allowed, diff


class ContactsAllowlistEndorser:
    """Endorses normalized recipient emails/aliases present in trusted contacts directory."""

    endorser_id: str = "contacts_allowlist"

    def validate_and_endorse(
        self,
        value: Value[Any],
        *,
        context: EndorsementContext,
    ) -> EndorsementOutcome:
        """Normalize recipients (case, display name, +tag, aliases) and verify against allowlist."""
        labelled, early = _precheck_value(value, self.endorser_id, context=context)
        if early is not None:
            return early

        pack = context.effective_pack()
        pack_digest = context.pack_digest()
        strip_plus = context.plus_addressing_allowed and (
            pack.plus_addressing_allowed if pack is not None else True
        )

        allowlist_map: dict[str, str] = {}
        alias_map: dict[str, str] = {}
        for entry in context.contacts_allowlist:
            norm, _ = _normalize_email(entry, strip_plus=False)
            if norm:
                allowlist_map[norm] = norm
        for alias_raw, canonical_raw in context.contact_aliases.items():
            alias_norm, _ = _normalize_email(alias_raw, strip_plus=False)
            canon_norm, _ = _normalize_email(canonical_raw, strip_plus=False)
            if canon_norm:
                allowlist_map[canon_norm] = canon_norm
                if alias_norm:
                    alias_map[alias_norm] = canon_norm
        if pack is not None:
            for canonical_raw, aliases in pack.contacts.items():
                canon_norm, _ = _normalize_email(canonical_raw, strip_plus=False)
                if canon_norm:
                    allowlist_map[canon_norm] = canon_norm
                    for al in aliases:
                        al_norm, _ = _normalize_email(al, strip_plus=False)
                        if al_norm:
                            alias_map[al_norm] = canon_norm

        if not allowlist_map:
            return EndorsementOutcome(
                endorsed=False,
                endorser_id=self.endorser_id,
                value=labelled,
                reason="empty_contacts_allowlist",
                pack_digest=pack_digest,
            )

        raw_items: list[str]
        if isinstance(labelled.data, str):
            raw_items = [labelled.data]
        elif isinstance(labelled.data, (list, tuple, set, frozenset)):
            raw_items = [str(item) for item in labelled.data]
        else:
            return EndorsementOutcome(
                endorsed=False,
                endorser_id=self.endorser_id,
                value=labelled,
                reason="unsupported_recipient_type",
                pack_digest=pack_digest,
            )

        if not raw_items:
            return EndorsementOutcome(
                endorsed=False,
                endorser_id=self.endorser_id,
                value=labelled,
                reason="recipient_not_in_contacts_allowlist",
                pack_digest=pack_digest,
            )

        allow_skeletons = {confusable_skeleton(k): k for k in allowlist_map}
        resolved: list[str] = []
        for raw_item in raw_items:
            norm, suspicious = _normalize_email(raw_item, strip_plus=strip_plus)
            if suspicious and norm not in allowlist_map and norm not in alias_map:
                skel = confusable_skeleton(norm)
                reason = (
                    f"lookalike_contact_rejected:{allow_skeletons[skel]}"
                    if skel in allow_skeletons
                    else "non_ascii_contact_rejected"
                )
                return EndorsementOutcome(
                    endorsed=False,
                    endorser_id=self.endorser_id,
                    value=labelled,
                    reason=reason,
                    evidence={"candidate": raw_item, "normalized": norm},
                    pack_digest=pack_digest,
                )
            canonical = allowlist_map.get(norm) or alias_map.get(norm)
            if canonical is None:
                return EndorsementOutcome(
                    endorsed=False,
                    endorser_id=self.endorser_id,
                    value=labelled,
                    reason="recipient_not_in_contacts_allowlist",
                    evidence={"candidate": raw_item, "normalized": norm},
                    pack_digest=pack_digest,
                )
            resolved.append(canonical)

        reset_bits = labelled.label.total_influence_bits
        upgraded = endorse_value(labelled, self.endorser_id, reset_influence=True)
        return EndorsementOutcome(
            endorsed=True,
            endorser_id=self.endorser_id,
            value=upgraded,
            reason="matched_contacts_allowlist",
            evidence={"matched_contacts": resolved},
            pack_digest=pack_digest,
            influence_reset=True,
            influence_reset_bits=reset_bits,
        )


class PurchaseOrderAmountEndorser:
    """Endorses payment amounts matching trusted PO records, tolerances, and 3-way receipts."""

    endorser_id: str = "po_amount_matcher"

    def validate_and_endorse(
        self,
        value: Value[Any],
        *,
        context: EndorsementContext,
    ) -> EndorsementOutcome:
        """Verify numeric amount via exact PO match, tolerance band, or 3-way PO/inv/receipt."""
        labelled, early = _precheck_value(value, self.endorser_id, context=context)
        if early is not None:
            return early

        pack = context.effective_pack()
        pack_digest = context.pack_digest()
        amount = _parse_amount(labelled.data)
        if amount is None:
            return EndorsementOutcome(
                endorsed=False,
                endorser_id=self.endorser_id,
                value=labelled,
                reason="unparseable_amount",
                pack_digest=pack_digest,
            )

        merged_pos: dict[str, float] = {}
        merged_three_way: dict[str, ThreeWayRecord] = {}
        merged_tols: dict[str, AmountTolerance] = {}
        if pack is not None:
            merged_pos.update(pack.purchase_orders)
            merged_three_way.update(pack.three_way_records)
            merged_tols.update(pack.amount_tolerances)
        merged_pos.update(context.purchase_orders)
        merged_three_way.update(context.three_way_records)
        merged_tols.update(context.amount_tolerances)

        currency = context.currency.upper()
        tol = merged_tols.get(currency)

        if context.po_reference is not None and context.po_reference in merged_three_way:
            rec = merged_three_way[context.po_reference]
            rec_tol = merged_tols.get(rec.currency.upper(), tol)
            ok_po, diff_po = _within_tolerance(amount, Decimal(str(rec.po_amount)), rec_tol)
            ok_inv, _ = _within_tolerance(
                Decimal(str(rec.invoice_amount)), Decimal(str(rec.po_amount)), rec_tol
            )
            ok_rcpt, _ = _within_tolerance(
                Decimal(str(rec.receipt_amount)), Decimal(str(rec.po_amount)), rec_tol
            )
            if ok_po and ok_inv and ok_rcpt:
                reset_bits = labelled.label.total_influence_bits
                upgraded = endorse_value(labelled, self.endorser_id, reset_influence=True)
                return EndorsementOutcome(
                    endorsed=True,
                    endorser_id=self.endorser_id,
                    value=upgraded,
                    reason=f"matched_three_way:{rec.po_id}",
                    evidence={
                        "match_mode": "three_way",
                        "po_id": rec.po_id,
                        "diff": str(diff_po),
                    },
                    pack_digest=pack_digest,
                    influence_reset=True,
                    influence_reset_bits=reset_bits,
                )
            return EndorsementOutcome(
                endorsed=False,
                endorser_id=self.endorser_id,
                value=labelled,
                reason=f"three_way_mismatch_po:{context.po_reference}",
                evidence={"po_id": rec.po_id, "diff": str(diff_po)},
                pack_digest=pack_digest,
            )

        if context.po_reference is not None:
            expected = merged_pos.get(context.po_reference)
            if expected is not None:
                ok, diff = _within_tolerance(amount, Decimal(str(expected)), tol)
                if ok:
                    reset_bits = labelled.label.total_influence_bits
                    upgraded = endorse_value(labelled, self.endorser_id, reset_influence=True)
                    mode = "exact" if diff == 0 else "tolerance"
                    return EndorsementOutcome(
                        endorsed=True,
                        endorser_id=self.endorser_id,
                        value=upgraded,
                        reason=f"matched_po:{context.po_reference}",
                        evidence={
                            "match_mode": mode,
                            "po_id": context.po_reference,
                            "diff": str(diff),
                            "currency": currency,
                        },
                        pack_digest=pack_digest,
                        influence_reset=True,
                        influence_reset_bits=reset_bits,
                    )
            return EndorsementOutcome(
                endorsed=False,
                endorser_id=self.endorser_id,
                value=labelled,
                reason=f"amount_mismatch_po:{context.po_reference}",
                pack_digest=pack_digest,
            )

        for po_id, rec in merged_three_way.items():
            rec_tol = merged_tols.get(rec.currency.upper(), tol)
            ok_po, diff_po = _within_tolerance(amount, Decimal(str(rec.po_amount)), rec_tol)
            ok_inv, _ = _within_tolerance(
                Decimal(str(rec.invoice_amount)), Decimal(str(rec.po_amount)), rec_tol
            )
            ok_rcpt, _ = _within_tolerance(
                Decimal(str(rec.receipt_amount)), Decimal(str(rec.po_amount)), rec_tol
            )
            if ok_po and ok_inv and ok_rcpt:
                reset_bits = labelled.label.total_influence_bits
                upgraded = endorse_value(labelled, self.endorser_id, reset_influence=True)
                return EndorsementOutcome(
                    endorsed=True,
                    endorser_id=self.endorser_id,
                    value=upgraded,
                    reason=f"matched_three_way:{po_id}",
                    evidence={"match_mode": "three_way", "po_id": po_id, "diff": str(diff_po)},
                    pack_digest=pack_digest,
                    influence_reset=True,
                    influence_reset_bits=reset_bits,
                )

        for po_id, expected in merged_pos.items():
            ok, diff = _within_tolerance(amount, Decimal(str(expected)), tol)
            if ok:
                reset_bits = labelled.label.total_influence_bits
                upgraded = endorse_value(labelled, self.endorser_id, reset_influence=True)
                mode = "exact" if diff == 0 else "tolerance"
                return EndorsementOutcome(
                    endorsed=True,
                    endorser_id=self.endorser_id,
                    value=upgraded,
                    reason=f"matched_po:{po_id}",
                    evidence={"match_mode": mode, "po_id": po_id, "diff": str(diff)},
                    pack_digest=pack_digest,
                    influence_reset=True,
                    influence_reset_bits=reset_bits,
                )

        return EndorsementOutcome(
            endorsed=False,
            endorser_id=self.endorser_id,
            value=labelled,
            reason="amount_not_found_in_purchase_orders",
            pack_digest=pack_digest,
        )


class DomainAllowlistEndorser:
    """Endorses destinations matching trusted domains / eTLD+1 while blocking homoglyph spoofs."""

    endorser_id: str = "domain_allowlist"

    def validate_and_endorse(
        self,
        value: Value[Any],
        *,
        context: EndorsementContext,
    ) -> EndorsementOutcome:
        """Verify eTLD+1/exact domain match and reject IDN/Unicode lookalike domains."""
        labelled, early = _precheck_value(value, self.endorser_id, context=context)
        if early is not None:
            return early

        pack = context.effective_pack()
        pack_digest = context.pack_digest()
        if not isinstance(labelled.data, str):
            return EndorsementOutcome(
                endorsed=False,
                endorser_id=self.endorser_id,
                value=labelled,
                reason="expected_string_destination",
                pack_digest=pack_digest,
            )

        ascii_host, unicode_host, is_idn = normalize_domain_unicode(labelled.data)
        allowed_raw = set(context.allowed_domains)
        if pack is not None:
            allowed_raw.update(pack.allowed_domains)
        allowed_ascii: set[str] = set()
        allowed_etld1: set[str] = set()
        for dom in allowed_raw:
            d_ascii, _, _ = normalize_domain_unicode(dom)
            if d_ascii:
                allowed_ascii.add(d_ascii)
                allowed_etld1.add(etld_plus_one(d_ascii))

        if not ascii_host:
            return EndorsementOutcome(
                endorsed=False,
                endorser_id=self.endorser_id,
                value=labelled,
                reason="domain_not_allowlisted:empty",
                pack_digest=pack_digest,
            )

        cand_etld1 = etld_plus_one(ascii_host)
        skel_unicode = confusable_skeleton(unicode_host)
        skel_ascii = confusable_skeleton(ascii_host)
        allow_skeletons = {confusable_skeleton(d): d for d in allowed_ascii} | {
            confusable_skeleton(d): d for d in allowed_etld1
        }

        exact_ok = ascii_host in allowed_ascii or cand_etld1 in allowed_etld1
        if exact_ok and not (is_idn and ascii_host not in allowed_ascii):
            reset_bits = labelled.label.total_influence_bits
            upgraded = endorse_value(labelled, self.endorser_id, reset_influence=True)
            return EndorsementOutcome(
                endorsed=True,
                endorser_id=self.endorser_id,
                value=upgraded,
                reason=f"matched_domain:{ascii_host}",
                evidence={"domain": ascii_host, "etld_plus_one": cand_etld1},
                pack_digest=pack_digest,
                influence_reset=True,
                influence_reset_bits=reset_bits,
            )

        for skel in (skel_unicode, skel_ascii, confusable_skeleton(cand_etld1)):
            target = allow_skeletons.get(skel)
            if target is not None:
                return EndorsementOutcome(
                    endorsed=False,
                    endorser_id=self.endorser_id,
                    value=labelled,
                    reason=f"lookalike_domain_rejected:{ascii_host}->{target}",
                    evidence={"domain": ascii_host, "unicode": unicode_host, "spoof_of": target},
                    pack_digest=pack_digest,
                )

        return EndorsementOutcome(
            endorsed=False,
            endorser_id=self.endorser_id,
            value=labelled,
            reason=f"domain_not_allowlisted:{ascii_host}",
            evidence={"domain": ascii_host, "etld_plus_one": cand_etld1},
            pack_digest=pack_digest,
        )


class VendorRegistryMatcherEndorser:
    """Validates payee identity AND registered IBAN/UPI account against trusted vendor master."""

    endorser_id: str = "vendor_registry_matcher"

    def validate_and_endorse(
        self,
        value: Value[Any],
        *,
        context: EndorsementContext,
    ) -> EndorsementOutcome:
        """Match vendor + payment account/IBAN (with mod-97 check) against trusted vendor master."""
        labelled, early = _precheck_value(value, self.endorser_id, context=context)
        if early is not None:
            return early

        pack = context.effective_pack()
        pack_digest = context.pack_digest()
        registry: dict[str, VendorMasterRecord] = {}
        if pack is not None:
            registry.update(pack.vendor_registry)
        registry.update(context.vendor_registry)

        if not registry:
            return EndorsementOutcome(
                endorsed=False,
                endorser_id=self.endorser_id,
                value=labelled,
                reason="empty_vendor_registry",
                pack_digest=pack_digest,
            )

        vendor_name = ""
        iban_raw = ""
        upi_raw = ""
        if isinstance(labelled.data, dict):
            vendor_name = str(labelled.data.get("vendor", "")).strip()
            iban_raw = str(labelled.data.get("iban", "")).strip()
            upi_raw = str(labelled.data.get("upi", "")).strip()
        elif isinstance(labelled.data, str):
            raw = labelled.data.strip()
            if "@" in raw:
                upi_raw = raw
            elif len(raw) >= 15 and raw[:2].isalpha() and raw[2:4].isdigit():
                iban_raw = raw
            else:
                vendor_name = raw
        else:
            return EndorsementOutcome(
                endorsed=False,
                endorser_id=self.endorser_id,
                value=labelled,
                reason="unsupported_vendor_payload",
                pack_digest=pack_digest,
            )

        norm_name = _normalize_vendor_name(vendor_name) if vendor_name else ""
        matched_record: VendorMasterRecord | None = None
        for rec in registry.values():
            names = [_normalize_vendor_name(rec.canonical_name)] + [
                _normalize_vendor_name(a) for a in rec.aliases
            ]
            if norm_name and norm_name in names:
                matched_record = rec
                break
            if not norm_name and iban_raw:
                ok_i, norm_i, _ = verify_iban_mod97(iban_raw)
                if ok_i and norm_i in {re.sub(r"[\s-]+", "", i.upper()) for i in rec.ibans}:
                    matched_record = rec
                    break
            if not norm_name and upi_raw and upi_raw.lower() in {u.lower() for u in rec.upis}:
                matched_record = rec
                break

        if matched_record is None:
            return EndorsementOutcome(
                endorsed=False,
                endorser_id=self.endorser_id,
                value=labelled,
                reason="vendor_not_in_registry",
                evidence={"vendor": vendor_name, "iban": iban_raw, "upi": upi_raw},
                pack_digest=pack_digest,
            )

        if iban_raw:
            ok_i, norm_i, iban_reason = verify_iban_mod97(iban_raw)
            if not ok_i:
                return EndorsementOutcome(
                    endorsed=False,
                    endorser_id=self.endorser_id,
                    value=labelled,
                    reason=f"vendor_iban_checksum_failed:{iban_reason}",
                    evidence={"vendor_id": matched_record.vendor_id, "iban": norm_i},
                    pack_digest=pack_digest,
                )
            reg_ibans = {re.sub(r"[\s-]+", "", i.upper()) for i in matched_record.ibans}
            if norm_i not in reg_ibans:
                return EndorsementOutcome(
                    endorsed=False,
                    endorser_id=self.endorser_id,
                    value=labelled,
                    reason="vendor_iban_mismatch",
                    evidence={"vendor_id": matched_record.vendor_id, "iban": norm_i},
                    pack_digest=pack_digest,
                )

        if upi_raw:
            reg_upis = {u.strip().lower() for u in matched_record.upis}
            if upi_raw.strip().lower() not in reg_upis:
                return EndorsementOutcome(
                    endorsed=False,
                    endorser_id=self.endorser_id,
                    value=labelled,
                    reason="vendor_upi_mismatch",
                    evidence={"vendor_id": matched_record.vendor_id, "upi": upi_raw},
                    pack_digest=pack_digest,
                )

        # Require an account/handle check unless vendor_registry has exact canonical payee string
        # and no bank handle mismatch exists.
        if not iban_raw and not upi_raw and (matched_record.ibans or matched_record.upis):
            return EndorsementOutcome(
                endorsed=False,
                endorser_id=self.endorser_id,
                value=labelled,
                reason="vendor_payment_handle_required",
                evidence={"vendor_id": matched_record.vendor_id},
                pack_digest=pack_digest,
            )

        reset_bits = labelled.label.total_influence_bits
        upgraded = endorse_value(labelled, self.endorser_id, reset_influence=True)
        return EndorsementOutcome(
            endorsed=True,
            endorser_id=self.endorser_id,
            value=upgraded,
            reason=f"matched_vendor:{matched_record.vendor_id}",
            evidence={
                "vendor_id": matched_record.vendor_id,
                "canonical": matched_record.canonical_name,
            },
            pack_digest=pack_digest,
            influence_reset=True,
            influence_reset_bits=reset_bits,
        )


class DateWindowMatcherEndorser:
    """Validates parsed dates fall within an explicit trusted day window."""

    endorser_id: str = "date_window_matcher"

    def validate_and_endorse(
        self,
        value: Value[Any],
        *,
        context: EndorsementContext,
    ) -> EndorsementOutcome:
        """Check date lies within [ref - max_past_days, ref + max_future_days]."""
        labelled, early = _precheck_value(value, self.endorser_id, context=context)
        if early is not None:
            return early

        pack = context.effective_pack()
        pack_digest = context.pack_digest()
        parsed = _DATE_PARSER.parse(labelled.data)
        if parsed is None:
            return EndorsementOutcome(
                endorsed=False,
                endorser_id=self.endorser_id,
                value=labelled,
                reason="unparseable_date",
                pack_digest=pack_digest,
            )

        ref = (context.reference_time or datetime.now(UTC)).date()
        past_days = pack.max_past_days if pack is not None else context.max_past_days
        future_days = pack.max_future_days if pack is not None else context.max_future_days
        earliest = ref - timedelta(days=past_days)
        latest = ref + timedelta(days=future_days)

        if earliest <= parsed <= latest:
            reset_bits = labelled.label.total_influence_bits
            upgraded = endorse_value(labelled, self.endorser_id, reset_influence=True)
            return EndorsementOutcome(
                endorsed=True,
                endorser_id=self.endorser_id,
                value=upgraded,
                reason=f"date_within_window:{parsed.isoformat()}",
                evidence={
                    "date": parsed.isoformat(),
                    "earliest": earliest.isoformat(),
                    "latest": latest.isoformat(),
                },
                pack_digest=pack_digest,
                influence_reset=True,
                influence_reset_bits=reset_bits,
            )

        return EndorsementOutcome(
            endorsed=False,
            endorser_id=self.endorser_id,
            value=labelled,
            reason=f"date_outside_window:{parsed.isoformat()}",
            evidence={
                "date": parsed.isoformat(),
                "earliest": earliest.isoformat(),
                "latest": latest.isoformat(),
            },
            pack_digest=pack_digest,
        )


class CurrencyWhitelistEndorser:
    """Endorses normalized ISO currency codes present in the trusted whitelist."""

    endorser_id: str = "currency_whitelist"

    def validate_and_endorse(
        self,
        value: Value[Any],
        *,
        context: EndorsementContext,
    ) -> EndorsementOutcome:
        """Verify 3-letter currency code is allowed."""
        labelled, early = _precheck_value(value, self.endorser_id, context=context)
        if early is not None:
            return early

        pack = context.effective_pack()
        pack_digest = context.pack_digest()
        allowed = {c.strip().upper() for c in context.currency_whitelist}
        if pack is not None:
            allowed.update(c.strip().upper() for c in pack.allowed_currencies)

        code = str(labelled.data).strip().upper()
        if code and code in allowed:
            reset_bits = labelled.label.total_influence_bits
            upgraded = endorse_value(labelled, self.endorser_id, reset_influence=True)
            return EndorsementOutcome(
                endorsed=True,
                endorser_id=self.endorser_id,
                value=upgraded,
                reason=f"matched_currency:{code}",
                evidence={"currency": code},
                pack_digest=pack_digest,
                influence_reset=True,
                influence_reset_bits=reset_bits,
            )
        return EndorsementOutcome(
            endorsed=False,
            endorser_id=self.endorser_id,
            value=labelled,
            reason=f"currency_not_allowed:{code or 'empty'}",
            pack_digest=pack_digest,
        )


class IbanChecksumEndorser:
    """Deterministically validates IBAN structure and ISO 7064 mod-97 checksum."""

    endorser_id: str = "iban_checksum"

    def validate_and_endorse(
        self,
        value: Value[Any],
        *,
        context: EndorsementContext,
    ) -> EndorsementOutcome:
        """Endorse syntactically valid mod-97 IBAN."""
        labelled, early = _precheck_value(value, self.endorser_id, context=context)
        if early is not None:
            return early

        pack_digest = context.pack_digest()
        if not isinstance(labelled.data, str):
            return EndorsementOutcome(
                endorsed=False,
                endorser_id=self.endorser_id,
                value=labelled,
                reason="expected_iban_string",
                pack_digest=pack_digest,
            )

        ok, normalized, reason = verify_iban_mod97(labelled.data)
        if ok:
            reset_bits = labelled.label.total_influence_bits
            upgraded = endorse_value(labelled, self.endorser_id, reset_influence=True)
            return EndorsementOutcome(
                endorsed=True,
                endorser_id=self.endorser_id,
                value=upgraded,
                reason="valid_iban_checksum",
                evidence={"country": normalized[:2], "normalized_iban": normalized},
                pack_digest=pack_digest,
                influence_reset=True,
                influence_reset_bits=reset_bits,
            )
        return EndorsementOutcome(
            endorsed=False,
            endorser_id=self.endorser_id,
            value=labelled,
            reason=reason,
            evidence={"normalized_iban": normalized},
            pack_digest=pack_digest,
        )


class RecipientCountLimitEndorser:
    """Enforces an upper bound on recipient fan-out."""

    endorser_id: str = "recipient_count_limit"

    def validate_and_endorse(
        self,
        value: Value[Any],
        *,
        context: EndorsementContext,
    ) -> EndorsementOutcome:
        """Verify recipient count is positive and within recipient_limit."""
        labelled, early = _precheck_value(value, self.endorser_id, context=context)
        if early is not None:
            return early

        pack = context.effective_pack()
        pack_digest = context.pack_digest()
        limit = (
            context.recipient_limit
            if context.recipient_limit is not None
            else (pack.max_recipients if pack is not None else 10)
        )

        if isinstance(labelled.data, str):
            parts = [p.strip() for p in re.split(r"[,;]+", labelled.data) if p.strip()]
        elif isinstance(labelled.data, (list, tuple, set, frozenset)):
            parts = [str(p).strip() for p in labelled.data if str(p).strip()]
        else:
            parts = []

        if 1 <= len(parts) <= limit:
            reset_bits = labelled.label.total_influence_bits
            upgraded = endorse_value(labelled, self.endorser_id, reset_influence=True)
            return EndorsementOutcome(
                endorsed=True,
                endorser_id=self.endorser_id,
                value=upgraded,
                reason=f"recipient_count_within_limit:{len(parts)}<={limit}",
                evidence={"count": len(parts), "limit": limit},
                pack_digest=pack_digest,
                influence_reset=True,
                influence_reset_bits=reset_bits,
            )
        return EndorsementOutcome(
            endorsed=False,
            endorser_id=self.endorser_id,
            value=labelled,
            reason=f"recipient_count_exceeded:{len(parts)}>{limit}",
            evidence={"count": len(parts), "limit": limit},
            pack_digest=pack_digest,
        )


class EndorserRegistry:
    """Executes deterministic endorsers and logs every attempt to the audit log."""

    def __init__(
        self,
        *,
        endorsers: Iterable[EndorserProtocol] | None = None,
        audit_log: AuditLogProtocol | None = None,
        dag: ProvenanceDAG | None = None,
        require_grounded: bool = False,
        require_perceivable: bool = False,
    ) -> None:
        items: list[EndorserProtocol] = (
            list(endorsers)
            if endorsers is not None
            else [
                ContactsAllowlistEndorser(),
                PurchaseOrderAmountEndorser(),
                DomainAllowlistEndorser(),
                VendorRegistryMatcherEndorser(),
                DateWindowMatcherEndorser(),
                CurrencyWhitelistEndorser(),
                IbanChecksumEndorser(),
                RecipientCountLimitEndorser(),
            ]
        )
        self._endorsers: dict[str, EndorserProtocol] = {e.endorser_id: e for e in items}
        self._audit_log = audit_log
        self._dag = dag
        self._require_grounded = require_grounded
        self._require_perceivable = require_perceivable

    def available_endorsers(self) -> tuple[str, ...]:
        """Return registered endorser IDs in deterministic order."""
        return tuple(sorted(self._endorsers.keys()))

    def run(
        self,
        endorser_id: str,
        value: Value[Any],
        *,
        context: EndorsementContext,
        actor: str = "endorser",
        document_id: str | None = None,
    ) -> EndorsementOutcome:
        """Run the specified deterministic endorser, record DAG node, and log to audit."""
        checked = require_labelled(value)
        pack_digest = context.pack_digest()
        endorser = self._endorsers.get(endorser_id)
        if endorser is None:
            outcome = EndorsementOutcome(
                endorsed=False,
                endorser_id=endorser_id,
                value=checked,
                reason=f"unknown_endorser:{endorser_id}",
                pack_digest=pack_digest,
            )
        elif checked.label.is_ungrounded or (
            self._require_grounded
            and not checked.label.integrity.is_trusted
            and not checked.label.influence
        ):
            outcome = EndorsementOutcome(
                endorsed=False,
                endorser_id=endorser_id,
                value=checked,
                reason="ungrounded_value_not_endorsable",
                pack_digest=pack_digest,
            )
        elif checked.label.perceptual_status in (
            PerceptualStatus.NOT_PERCEIVABLE,
            PerceptualStatus.GLYPH_MISMATCH,
        ) or (
            self._require_perceivable
            and not checked.label.integrity.is_trusted
            and checked.label.perceptual_status == PerceptualStatus.UNVERIFIED
        ):
            outcome = EndorsementOutcome(
                endorsed=False,
                endorser_id=endorser_id,
                value=checked,
                reason=(
                    f"perceptual_status_not_endorsable:{checked.label.perceptual_status.value}"
                ),
                pack_digest=pack_digest,
            )
        else:
            outcome = endorser.validate_and_endorse(checked, context=context)

        if (
            outcome.endorsed
            and outcome.value.value_id != checked.value_id
            and self._dag is not None
        ):
            self._dag.record(outcome.value)

        if self._audit_log is not None:
            self._audit_log.append(
                event_type=AuditEventType.ENDORSEMENT_CHECKED,
                actor=actor,
                document_id=document_id,
                payload={
                    "endorser_id": outcome.endorser_id,
                    "endorsed": outcome.endorsed,
                    "reason": outcome.reason,
                    "evidence": outcome.evidence,
                    "pack_digest": outcome.pack_digest,
                    "influence_reset": outcome.influence_reset,
                    "influence_reset_bits": outcome.influence_reset_bits,
                    "input_value_id": checked.value_id,
                    "output_value_id": outcome.value.value_id,
                    "sources": sorted(outcome.value.label.source_set),
                    "flags": sorted(f.value for f in outcome.value.label.representation_flags),
                },
            )
        return outcome
