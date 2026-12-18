"""Versioned, digest-verified, optionally Ed25519-signed YAML policy packs."""

from __future__ import annotations

import hashlib
import importlib
import re
import unicodedata
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from provguard.audit.log import canonical_json
from provguard.core.exceptions import PolicyViolationError
from provguard.core.protocols import AuditLogProtocol
from provguard.core.types import AuditEventType
from provguard.provenance.labels import Label

_COMMON_MULTI_LEVEL_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "co.in",
        "org.in",
        "gov.in",
        "ac.in",
        "com.au",
        "net.au",
        "org.au",
        "co.jp",
        "ne.jp",
        "or.jp",
        "com.br",
        "com.cn",
        "com.sg",
    }
)

_CONFUSABLE_SKELETON_MAP: dict[str, str] = {
    "\u0430": "a",
    "\u0435": "e",
    "\u043e": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0443": "y",
    "\u0445": "x",
    "\u0456": "i",
    "\u0455": "s",
    "\u0458": "j",
    "\u03b1": "a",
    "\u03bf": "o",
    "\u03c1": "p",
    "\u03bd": "v",
    "\u03b5": "e",
    "\u03b9": "i",
    "\u0131": "i",
    "0": "o",
    "1": "l",
}

_IBAN_COUNTRY_LENGTHS: dict[str, int] = {
    "AL": 28,
    "AD": 24,
    "AT": 20,
    "AZ": 28,
    "BH": 22,
    "BE": 16,
    "BA": 20,
    "BR": 29,
    "BG": 22,
    "CR": 22,
    "HR": 21,
    "CY": 28,
    "CZ": 24,
    "DK": 18,
    "DO": 28,
    "EE": 20,
    "FI": 18,
    "FR": 27,
    "DE": 22,
    "GI": 23,
    "GR": 27,
    "HU": 28,
    "IS": 26,
    "IE": 22,
    "IL": 23,
    "IT": 27,
    "JO": 30,
    "KZ": 20,
    "KW": 30,
    "LV": 21,
    "LB": 28,
    "LI": 21,
    "LT": 20,
    "LU": 20,
    "MT": 31,
    "MC": 27,
    "ME": 22,
    "NL": 18,
    "NO": 15,
    "PK": 24,
    "PL": 28,
    "PT": 25,
    "QA": 29,
    "RO": 24,
    "SA": 24,
    "RS": 22,
    "SK": 24,
    "SI": 19,
    "ES": 24,
    "SE": 24,
    "CH": 21,
    "TR": 26,
    "AE": 23,
    "GB": 22,
}


def verify_iban_mod97(raw_iban: str) -> tuple[bool, str, str]:
    """Validate IBAN format and ISO 7064 mod-97 checksum.

    Returns (valid, normalized_iban, reason).
    """
    cleaned = re.sub(r"[\s-]+", "", raw_iban.strip().upper())
    if len(cleaned) < 15 or len(cleaned) > 34 or not cleaned.isalnum():
        return False, cleaned, "invalid_iban_shape"
    country = cleaned[:2]
    check_digits = cleaned[2:4]
    if not country.isalpha() or not check_digits.isdigit():
        return False, cleaned, "invalid_iban_country_or_check"
    expected_len = _IBAN_COUNTRY_LENGTHS.get(country)
    if expected_len is not None and len(cleaned) != expected_len:
        return False, cleaned, f"invalid_iban_length:{country}:{len(cleaned)}!={expected_len}"
    rearranged = cleaned[4:] + cleaned[:4]
    digits_str = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    remainder = 0
    for ch in digits_str:
        remainder = (remainder * 10 + int(ch)) % 97
    if remainder != 1:
        return False, cleaned, "invalid_iban_mod97_checksum"
    return True, cleaned, "valid_iban"


def normalize_domain_unicode(domain_or_url: str) -> tuple[str, str, bool]:
    """Extract normalized hostname, convert IDN/Punycode if possible, flag non-ASCII/punycode.

    Returns (ascii_domain, unicode_domain, is_idn_or_non_ascii).
    """
    cleaned = domain_or_url.strip().lower()
    if "@" in cleaned and "://" not in cleaned:
        host = cleaned.rsplit("@", 1)[1].strip()
    elif "://" in cleaned:
        host = (urlparse(cleaned).hostname or "").strip().lower()
    else:
        host = cleaned.split("/", 1)[0].split(":", 1)[0].strip().lower()
    host = host.rstrip(".")
    if not host:
        return "", "", False

    is_idn = any(ord(ch) > 127 for ch in host) or "xn--" in host
    ascii_host = host
    unicode_host = host
    try:
        if any(ord(ch) > 127 for ch in host):
            ascii_host = host.encode("idna").decode("ascii").lower()
        if "xn--" in ascii_host:
            unicode_host = ascii_host.encode("ascii").decode("idna").lower()
    except UnicodeError:
        pass
    return ascii_host, unicode_host, is_idn


def confusable_skeleton(text: str) -> str:
    """Compute a conservative ASCII lookalike skeleton for anti-spoofing comparisons."""
    nfkc = unicodedata.normalize("NFKC", text.strip().lower())
    out_chars: list[str] = []
    for ch in nfkc:
        mapped = _CONFUSABLE_SKELETON_MAP.get(ch)
        if mapped is not None:
            out_chars.append(mapped)
        elif unicodedata.category(ch).startswith("M"):
            continue
        elif ord(ch) < 128:
            out_chars.append(ch)
        else:
            out_chars.append(ch)
    return "".join(out_chars)


def etld_plus_one(domain: str) -> str:
    """Extract eTLD+1 using publicsuffix2 when available, or deterministic PSL tail fallback."""
    ascii_host, _, _ = normalize_domain_unicode(domain)
    if not ascii_host:
        return ""
    try:
        ps2: Any = importlib.import_module("publicsuffix2")
        reg = str(ps2.get_sld(ascii_host) or "").lower()
        if reg and "." in reg:
            return reg
    except ImportError:
        pass

    labels = [lbl for lbl in ascii_host.split(".") if lbl]
    if len(labels) <= 2:
        return ".".join(labels)
    tail2 = ".".join(labels[-2:])
    if tail2 in _COMMON_MULTI_LEVEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return tail2


class AmountTolerance(BaseModel):
    """Per-currency tolerance band for PO amount matching."""

    model_config = ConfigDict(frozen=True)

    abs_tolerance: float = Field(default=0.0, ge=0.0)
    pct_tolerance: float = Field(default=0.0, ge=0.0, le=1.0)


class ThreeWayRecord(BaseModel):
    """Trusted PO + Invoice + Goods Receipt record for three-way matching."""

    model_config = ConfigDict(frozen=True)

    po_id: str
    po_amount: float = Field(ge=0.0)
    invoice_amount: float = Field(ge=0.0)
    receipt_amount: float = Field(ge=0.0)
    currency: str = "USD"


class VendorMasterRecord(BaseModel):
    """Trusted vendor master entry in a policy pack."""

    model_config = ConfigDict(frozen=True)

    vendor_id: str = Field(min_length=1)
    canonical_name: str = Field(min_length=1)
    aliases: tuple[str, ...] = ()
    ibans: tuple[str, ...] = ()
    upis: tuple[str, ...] = ()
    domains: tuple[str, ...] = ()
    emails: tuple[str, ...] = ()


class PolicyPack(BaseModel):
    """Declarative, versioned enterprise policy data loaded from trusted YAML."""

    model_config = ConfigDict(frozen=True)

    pack_id: str = Field(min_length=1)
    version: str = Field(min_length=1)
    description: str = ""
    contacts: dict[str, tuple[str, ...]] = Field(default_factory=dict)
    plus_addressing_allowed: bool = True
    allowed_domains: tuple[str, ...] = ()
    purchase_orders: dict[str, float] = Field(default_factory=dict)
    three_way_records: dict[str, ThreeWayRecord] = Field(default_factory=dict)
    amount_tolerances: dict[str, AmountTolerance] = Field(default_factory=dict)
    vendor_registry: dict[str, VendorMasterRecord] = Field(default_factory=dict)
    allowed_currencies: tuple[str, ...] = ("USD", "EUR", "GBP", "INR")
    max_past_days: int = Field(default=365, ge=0)
    max_future_days: int = Field(default=90, ge=0)
    max_recipients: int = Field(default=10, ge=1)
    signature_hex: str | None = None
    source_label: Label = Field(default_factory=Label.trusted_system)

    @field_validator("source_label")
    @classmethod
    def _reject_untrusted_source_label(cls, label: Label) -> Label:
        if not label.integrity.is_trusted or label.has_disqualifying_flags:
            raise PolicyViolationError(
                "PolicyPack must originate from a TRUSTED_SYSTEM/TRUSTED_USER source "
                "without disqualifying flags"
            )
        return label


class LoadedPolicyPack(BaseModel):
    """Verified policy pack bundled with its canonical SHA-256 digest."""

    model_config = ConfigDict(frozen=True)

    pack: PolicyPack
    digest_sha256: str = Field(min_length=64, max_length=64)
    signature_verified: bool = False
    loaded_at: datetime


def compute_pack_digest(raw_payload: dict[str, Any]) -> str:
    """Compute canonical SHA-256 over PolicyPack fields excluding signature_hex."""
    unsigned = {k: v for k, v in raw_payload.items() if k != "signature_hex"}
    return hashlib.sha256(canonical_json(unsigned).encode("utf-8")).hexdigest()


def sign_policy_pack_payload(raw_payload: dict[str, Any], private_key_pem: bytes) -> str:
    """Sign a PolicyPack dict payload using an Ed25519 private key PEM (requires cryptography)."""
    serialization: Any = importlib.import_module("cryptography.hazmat.primitives.serialization")
    ed25519_mod: Any = importlib.import_module("cryptography.hazmat.primitives.asymmetric.ed25519")
    priv = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(priv, ed25519_mod.Ed25519PrivateKey):
        raise PolicyViolationError("Expected Ed25519PrivateKey for policy pack signing")
    digest = compute_pack_digest(raw_payload).encode("utf-8")
    sig_bytes: bytes = priv.sign(digest)
    return sig_bytes.hex()


def verify_policy_pack_signature(
    raw_payload: dict[str, Any],
    *,
    signature_hex: str,
    public_key_pem: bytes,
) -> bool:
    """Verify Ed25519 signature over the canonical pack digest."""
    try:
        serialization: Any = importlib.import_module("cryptography.hazmat.primitives.serialization")
        ed25519_mod: Any = importlib.import_module(
            "cryptography.hazmat.primitives.asymmetric.ed25519"
        )
        exceptions_mod: Any = importlib.import_module("cryptography.exceptions")
        pub = serialization.load_pem_public_key(public_key_pem)
        if not isinstance(pub, ed25519_mod.Ed25519PublicKey):
            return False
        sig_bytes = bytes.fromhex(signature_hex)
        digest = compute_pack_digest(raw_payload).encode("utf-8")
        pub.verify(sig_bytes, digest)
        return True
    except (ValueError, ImportError, exceptions_mod.InvalidSignature):
        return False
    except Exception:
        return False


def load_policy_pack(
    yaml_source: Path | str,
    *,
    public_key_pem: bytes | None = None,
    strict_signed: bool = False,
    source_label: Label | None = None,
    audit_log: AuditLogProtocol | None = None,
    actor: str = "policy_loader",
) -> LoadedPolicyPack:
    """Parse, trust-check, hash, and optionally Ed25519-verify a YAML PolicyPack."""
    effective_label = source_label if source_label is not None else Label.trusted_system()
    if not effective_label.integrity.is_trusted or effective_label.has_disqualifying_flags:
        raise PolicyViolationError(
            "Refusing to load PolicyPack from untrusted or flagged source (fail-closed)"
        )

    raw_text = (
        yaml_source.read_text(encoding="utf-8") if isinstance(yaml_source, Path) else yaml_source
    )
    parsed = yaml.safe_load(raw_text)
    if not isinstance(parsed, dict):
        raise PolicyViolationError("PolicyPack YAML must decode to a mapping")

    pack = PolicyPack.model_validate({**parsed, "source_label": effective_label})
    digest = compute_pack_digest(parsed)
    sig_verified = False

    if pack.signature_hex:
        if public_key_pem is None:
            if strict_signed:
                raise PolicyViolationError(
                    "Strict mode requires public_key_pem to verify PolicyPack"
                )
        else:
            sig_verified = verify_policy_pack_signature(
                parsed,
                signature_hex=pack.signature_hex,
                public_key_pem=public_key_pem,
            )
            if not sig_verified:
                raise PolicyViolationError(
                    f"PolicyPack {pack.pack_id!r} failed Ed25519 signature verification (tampered)"
                )
    elif strict_signed:
        raise PolicyViolationError(
            f"PolicyPack {pack.pack_id!r} is unsigned and strict_signed=True (fail-closed)"
        )

    if audit_log is not None:
        audit_log.append(
            event_type=AuditEventType.POLICY_PACK_LOADED,
            actor=actor,
            payload={
                "pack_id": pack.pack_id,
                "version": pack.version,
                "digest_sha256": digest,
                "signature_verified": sig_verified,
            },
        )

    return LoadedPolicyPack(
        pack=pack,
        digest_sha256=digest,
        signature_verified=sig_verified,
        loaded_at=datetime.now(UTC),
    )
