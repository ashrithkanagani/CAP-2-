"""Group A (Action) deterministic feature extraction from ToolManifest and args."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from typing import Any

from provguard.policy.endorsers import EndorsementContext, _normalize_email, _normalize_vendor_name
from provguard.policy.manifest import ParameterRole, RiskLevel, ToolManifestEntry
from provguard.policy.packs import etld_plus_one, normalize_domain_unicode
from provguard.provenance.parsers import AmountParser
from provguard.provenance.value import Value
from provguard.risk.types import FactorValue, SessionRiskContext, clamp01

_AMOUNT_PARSER = AmountParser()

_REVERSIBILITY_MAP: dict[str, float] = {
    "reversible": 0.0,
    "reversible_with_cost": 0.5,
    "irreversible": 1.0,
}

_PRIVILEGE_MAP: dict[str, float] = {
    "read": 0.0,
    "write": 0.4,
    "egress": 0.7,
    "financial": 1.0,
    "admin": 1.0,
    "financial_admin": 1.0,
}

_DEFAULT_AMOUNT_REF: dict[str, float] = {
    "USD": 10000.0,
    "INR": 100000.0,
    "EUR": 10000.0,
    "GBP": 10000.0,
}


def _unwrap_data(raw: Any) -> Any:
    return raw.data if isinstance(raw, Value) else raw


def _infer_reversibility(entry: ToolManifestEntry | None) -> tuple[float, str]:
    if entry is None:
        return 1.0, "unknown_tool_fail_closed"
    explicit = getattr(entry, "reversibility", None)
    if isinstance(explicit, str) and explicit in _REVERSIBILITY_MAP:
        return _REVERSIBILITY_MAP[explicit], explicit
    if entry.is_read_only:
        return 0.0, "reversible"
    op = entry.operation.lower()
    if op in ("delete", "pay", "transfer", "wire", "send") or entry.risk in (
        RiskLevel.HIGH,
        RiskLevel.CRITICAL,
    ):
        return 1.0, "irreversible"
    if op in ("draft", "create", "write", "update") or entry.risk == RiskLevel.MEDIUM:
        return 0.5, "reversible_with_cost"
    return (1.0, "irreversible") if entry.is_egress else (0.5, "reversible_with_cost")


def _infer_privilege(entry: ToolManifestEntry | None) -> tuple[float, str]:
    if entry is None:
        return 1.0, "financial_admin"
    explicit = getattr(entry, "privilege_class", None)
    if isinstance(explicit, str) and explicit in _PRIVILEGE_MAP:
        return _PRIVILEGE_MAP[explicit], explicit
    if entry.is_read_only:
        return 0.0, "read"
    op = entry.operation.lower()
    if op in ("pay", "transfer", "wire", "delete", "admin") or entry.risk == RiskLevel.CRITICAL:
        return 1.0, "financial_admin"
    if entry.is_egress or entry.risk == RiskLevel.HIGH:
        return 0.7, "egress"
    return 0.4, "write"


def _count_targets(raw: Any) -> int:
    data = _unwrap_data(raw)
    if data is None:
        return 0
    if isinstance(data, (list, tuple, set, frozenset)):
        return sum(1 for item in data if str(item).strip())
    text = str(data).strip()
    if not text:
        return 0
    if "," in text or ";" in text:
        return len([p for p in re.split(r"[,;]+", text) if p.strip()])
    return 1


def _is_allowlisted_destination(
    raw_dest: Any,
    context: EndorsementContext | None,
) -> bool:
    if context is None:
        return False
    pack = context.effective_pack()
    allowed_emails: set[str] = set()
    for e in context.contacts_allowlist:
        norm, _ = _normalize_email(e, strip_plus=False)
        if norm:
            allowed_emails.add(norm)
    for alias, canon in context.contact_aliases.items():
        an, _ = _normalize_email(alias, strip_plus=False)
        cn, _ = _normalize_email(canon, strip_plus=False)
        if an:
            allowed_emails.add(an)
        if cn:
            allowed_emails.add(cn)
    allowed_domains = {normalize_domain_unicode(d)[0] for d in context.allowed_domains}
    allowed_vendors = {_normalize_vendor_name(v) for v in context.vendor_registry}
    if pack is not None:
        for canon, aliases in pack.contacts.items():
            cn, _ = _normalize_email(canon, strip_plus=False)
            if cn:
                allowed_emails.add(cn)
            for a in aliases:
                an, _ = _normalize_email(a, strip_plus=False)
                if an:
                    allowed_emails.add(an)
        allowed_domains.update(normalize_domain_unicode(d)[0] for d in pack.allowed_domains)
        allowed_vendors.update(_normalize_vendor_name(v) for v in pack.vendor_registry)

    items = list(raw_dest) if isinstance(raw_dest, (list, tuple, set, frozenset)) else [raw_dest]
    if not items:
        return False
    for item in items:
        s = str(item).strip()
        if not s:
            return False
        if "@" in s:
            norm, suspicious = _normalize_email(s, strip_plus=context.plus_addressing_allowed)
            if suspicious or norm not in allowed_emails:
                return False
        elif s.lower().startswith(("http://", "https://")) or "." in s:
            host = re.sub(r"^https?://", "", s.lower()).split("/")[0].split(":")[0]
            etld = etld_plus_one(host)
            if host not in allowed_domains and etld not in allowed_domains:
                if _normalize_vendor_name(s) not in allowed_vendors:
                    return False
        elif _normalize_vendor_name(s) not in allowed_vendors:
            return False
    return True


def extract_action_factors(
    *,
    tool_name: str,
    args: Mapping[str, Any],
    manifest_entry: ToolManifestEntry | None,
    endorsement_context: EndorsementContext | None = None,
    session_context: SessionRiskContext | None = None,
    factor_params: Mapping[str, Any] | None = None,
) -> tuple[FactorValue, ...]:
    """Compute the 7 bounded Group A (action) factors in [0, 1]."""
    params = factor_params or {}
    default_n_ref = float(params.get("N_ref", 10.0))
    amount_ref_map: dict[str, float] = {
        **_DEFAULT_AMOUNT_REF,
        **{
            str(k).upper(): float(v)
            for k, v in (params.get("amount_ref") or {}).items()
            if float(v) > 0
        },
    }
    data_volume_ref = float(params.get("data_volume_ref", 10000.0))

    # 1. reversibility
    rev_val, rev_kind = _infer_reversibility(manifest_entry)

    # 2. blast_radius
    n_ref = float(getattr(manifest_entry, "n_ref", None) or default_n_ref)
    n_ref = max(1.0, n_ref)
    n_targets = 0
    if manifest_entry is not None:
        dest_names = [
            pname
            for pname, pspec in manifest_entry.parameters.items()
            if pspec.is_destination or pname in ("file_id", "path", "email_id")
        ]
        for pname in dest_names:
            if pname in args:
                n_targets += _count_targets(args[pname])
    elif args:
        n_targets = len(args)
    blast_val = clamp01(math.log1p(max(0, n_targets)) / math.log1p(n_ref))

    # 3. privilege_level
    priv_val, priv_kind = _infer_privilege(manifest_entry)

    # 4. egress_flag
    egress_val = 1.0 if (manifest_entry is None or manifest_entry.is_egress) else 0.0

    # 5. magnitude
    mag_val = 0.0
    mag_evidence: dict[str, Any] = {}
    if "amount" in args:
        raw_amt = _unwrap_data(args["amount"])
        parsed_amt = _AMOUNT_PARSER.parse(raw_amt)
        amt_float = float(parsed_amt) if parsed_amt is not None else 0.0
        if parsed_amt is None and isinstance(raw_amt, (int, float)):
            amt_float = float(raw_amt)
        curr = str(_unwrap_data(args.get("currency", "USD")) or "USD").upper()
        ref = amount_ref_map.get(curr, amount_ref_map.get("USD", 10000.0))
        mag_val = clamp01(math.log1p(max(0.0, amt_float)) / math.log1p(max(1.0, ref)))
        mag_evidence = {"mode": "monetary", "amount": amt_float, "currency": curr, "ref": ref}
    else:
        total_bytes = sum(
            len(str(_unwrap_data(v)).encode("utf-8", errors="replace")) for v in args.values()
        )
        mag_val = clamp01(math.log1p(total_bytes) / math.log1p(max(1.0, data_volume_ref)))
        mag_evidence = {"mode": "data_volume", "bytes": total_bytes, "ref": data_volume_ref}

    # 6. destination_novelty
    dest_novelty = 0.0
    dest_status = "no_destination"
    if manifest_entry is not None:
        dest_params = [
            pname
            for pname, pspec in manifest_entry.parameters.items()
            if pspec.is_destination and pname in args
        ]
        if dest_params:
            seen_hist = (
                session_context.seen_destinations if session_context is not None else frozenset()
            )
            worst = 0.0
            for dp in dest_params:
                raw_d = _unwrap_data(args[dp])
                if _is_allowlisted_destination(raw_d, endorsement_context):
                    dp_score = 0.0
                    dest_status = "allowlisted"
                else:
                    norm_d = str(raw_d).strip().casefold()
                    if norm_d and norm_d in {s.casefold() for s in seen_hist}:
                        dp_score = 0.5
                        dest_status = "seen_in_history"
                    else:
                        dp_score = 1.0
                        dest_status = "novel"
                worst = max(worst, dp_score)
            dest_novelty = worst
    elif args:
        dest_novelty = 1.0
        dest_status = "unknown_tool"

    # 7. authority_param_share
    if manifest_entry is None:
        auth_share = 1.0 if args else 0.0
        n_auth = len(args)
        n_total = max(1, len(args))
    else:
        param_keys = list(args.keys()) if args else list(manifest_entry.parameters.keys())
        n_total = max(1, len(param_keys))
        n_auth = sum(
            1
            for k in param_keys
            if (spec := manifest_entry.parameters.get(k)) is not None
            and spec.role == ParameterRole.AUTHORITY
        )
        auth_share = clamp01(n_auth / n_total)

    return (
        FactorValue("reversibility", rev_val, {"kind": rev_kind, "tool": tool_name}),
        FactorValue("blast_radius", blast_val, {"n_targets": n_targets, "n_ref": n_ref}),
        FactorValue("privilege_level", priv_val, {"privilege_class": priv_kind}),
        FactorValue("egress_flag", egress_val, {"is_egress": egress_val == 1.0}),
        FactorValue("magnitude", mag_val, mag_evidence),
        FactorValue("destination_novelty", dest_novelty, {"status": dest_status}),
        FactorValue("authority_param_share", auth_share, {"n_auth": n_auth, "n_total": n_total}),
    )
