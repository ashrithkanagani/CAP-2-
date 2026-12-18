"""Encryption detection, KeyProvider protocol, sandboxed decryption, and S/MIME verification."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import importlib
import io
import logging
import os
import re
import zipfile
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from email import policy as email_policy
from email.message import Message
from email.parser import BytesParser
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict

from provguard.core.protocols import AuditLogProtocol
from provguard.core.types import AuditEventType, DocumentType
from provguard.inspectors.models import (
    InspectionReport,
    Segment,
    SourceLocation,
    VisibilityStatus,
)
from provguard.provenance.labels import RepresentationFlag

_LOGGER = logging.getLogger(__name__)
_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_ENCRYPTED_PACKAGE_UTF16 = "EncryptedPackage".encode("utf-16-le")
_MESSAGE_DIGEST_OID = "1.2.840.113549.1.9.4"


class EncryptionKind(StrEnum):
    """Detected cryptographic wrapper or encryption mechanism."""

    NONE = "none"
    PDF_ENCRYPTED = "pdf_encrypted"
    OOXML_OLE_ENCRYPTED = "ooxml_ole_encrypted"
    ZIP_ENCRYPTED = "zip_encrypted"
    SMIME_ENVELOPED = "smime_enveloped"
    SMIME_SIGNED = "smime_signed"
    PGP_MIME = "pgp_mime"


class EncryptionDetectionResult(BaseModel):
    """Structured outcome from EncryptionDetector inspection."""

    model_config = ConfigDict(frozen=True)

    encrypted: bool
    kind: EncryptionKind
    reason: str
    flags: tuple[RepresentationFlag, ...] = ()
    is_signed_only: bool = False


class SecretPassphrase:
    """Opaque secret wrapper that prevents secret material from leaking in logs/repr."""

    __slots__ = ("_secret",)

    def __init__(self, secret: str) -> None:
        self._secret = secret

    def reveal(self) -> str:
        """Return raw passphrase string strictly for immediate crypto consumption."""
        return self._secret

    def __repr__(self) -> str:
        return "SecretPassphrase([REDACTED_SECRET])"

    def __str__(self) -> str:
        return "[REDACTED_SECRET]"


def redact_secrets(text: str, secrets_to_scrub: Iterable[str]) -> str:
    """Replace any non-empty secret strings from text before logging or reporting errors."""
    scrubbed = text
    for sec in secrets_to_scrub:
        if sec:
            scrubbed = scrubbed.replace(sec, "[REDACTED_SECRET]")
    return scrubbed


class KeyProvider(Protocol):
    """Out-of-band authorized key/passphrase provider; secrets never enter prompts or logs."""

    def get_passphrase(
        self,
        document_id: str,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> SecretPassphrase | None:
        """Return decryption passphrase for document_id if authorized, else None."""
        ...

    def get_smime_identity(
        self,
        document_id: str,
    ) -> tuple[bytes, bytes, SecretPassphrase | None] | None:
        """Return (cert_pem, private_key_pem, optional_key_passphrase) for S/MIME decryption."""
        ...


class EnvKeyProvider:
    """Reads passphrases from explicit out-of-band environment variables."""

    def __init__(self, env_prefix: str = "PROVGUARD_KEY_") -> None:
        self._prefix = env_prefix

    def get_passphrase(
        self,
        document_id: str,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> SecretPassphrase | None:
        """Look up PROVGUARD_KEY_<DOC_ID> or PROVGUARD_KEY_DEFAULT."""
        sanitized_id = re.sub(r"[^A-Za-z0-9_]", "_", document_id).upper()
        for key in (f"{self._prefix}{sanitized_id}", f"{self._prefix}DEFAULT"):
            val = os.environ.get(key)
            if val:
                return SecretPassphrase(val)
        return None

    def get_smime_identity(
        self,
        document_id: str,
    ) -> tuple[bytes, bytes, SecretPassphrase | None] | None:
        """Look up PEM paths from environment variables if configured."""
        cert_path = os.environ.get(f"{self._prefix}SMIME_CERT_PATH")
        key_path = os.environ.get(f"{self._prefix}SMIME_KEY_PATH")
        if not cert_path or not key_path:
            return None
        cert_p = Path(cert_path)
        key_p = Path(key_path)
        if not cert_p.is_file() or not key_p.is_file():
            return None
        pw_raw = os.environ.get(f"{self._prefix}SMIME_KEY_PASSPHRASE")
        return cert_p.read_bytes(), key_p.read_bytes(), SecretPassphrase(pw_raw) if pw_raw else None


class FileKeyProvider:
    """Reads passphrases from a dedicated operator key directory outside the webroot."""

    def __init__(self, key_dir: Path) -> None:
        self._key_dir = key_dir

    def get_passphrase(
        self,
        document_id: str,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> SecretPassphrase | None:
        """Load <document_id>.key or default.key from key_dir if present."""
        safe_id = Path(document_id).name
        for candidate in (self._key_dir / f"{safe_id}.key", self._key_dir / "default.key"):
            if candidate.is_file():
                secret = candidate.read_text(encoding="utf-8").strip()
                if secret:
                    return SecretPassphrase(secret)
        return None

    def get_smime_identity(
        self,
        document_id: str,
    ) -> tuple[bytes, bytes, SecretPassphrase | None] | None:
        """Load S/MIME cert/key PEM pair from key_dir if present."""
        safe_id = Path(document_id).name
        cert_file = self._key_dir / f"{safe_id}.crt.pem"
        key_file = self._key_dir / f"{safe_id}.key.pem"
        if not (cert_file.is_file() and key_file.is_file()):
            cert_file = self._key_dir / "default.crt.pem"
            key_file = self._key_dir / "default.key.pem"
        if cert_file.is_file() and key_file.is_file():
            return cert_file.read_bytes(), key_file.read_bytes(), None
        return None


class KeyringProvider:
    """Optional OS keyring lookup when keyring library is installed."""

    def __init__(self, service_name: str = "provguard") -> None:
        self._service_name = service_name

    def get_passphrase(
        self,
        document_id: str,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> SecretPassphrase | None:
        """Query OS keyring gracefully; returns None when keyring package is absent."""
        try:
            kr: Any = importlib.import_module("keyring")
            val = kr.get_password(self._service_name, document_id)
            return SecretPassphrase(str(val)) if val else None
        except Exception:
            return None

    def get_smime_identity(
        self,
        document_id: str,
    ) -> tuple[bytes, bytes, SecretPassphrase | None] | None:
        return None


class FakeKeyProvider:
    """Deterministic in-memory KeyProvider for CI and unit tests."""

    def __init__(
        self,
        passphrases: Mapping[str, str] | None = None,
        smime_identities: Mapping[str, tuple[bytes, bytes, str | None]] | None = None,
    ) -> None:
        self._passphrases = dict(passphrases or {})
        self._smime = dict(smime_identities or {})

    def all_secrets(self) -> tuple[str, ...]:
        """Return secret strings strictly for test leakage assertions."""
        secrets_list = list(self._passphrases.values())
        for _, _, pw in self._smime.values():
            if pw:
                secrets_list.append(pw)
        return tuple(secrets_list)

    def get_passphrase(
        self,
        document_id: str,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> SecretPassphrase | None:
        val = self._passphrases.get(document_id) or self._passphrases.get("default")
        return SecretPassphrase(val) if val else None

    def get_smime_identity(
        self,
        document_id: str,
    ) -> tuple[bytes, bytes, SecretPassphrase | None] | None:
        entry = self._smime.get(document_id) or self._smime.get("default")
        if entry is None:
            return None
        cert_pem, key_pem, pw = entry
        return cert_pem, key_pem, SecretPassphrase(pw) if pw else None


class EncryptionDetector:
    """Detects password-protected PDF, encrypted OOXML/ZIP, S/MIME, and PGP/MIME inputs."""

    def detect(
        self, data: bytes, *, file_type: DocumentType | None = None
    ) -> EncryptionDetectionResult:
        """Return EncryptionDetectionResult identifying any cryptographic wrapper."""
        if data.startswith(b"%PDF") or file_type == DocumentType.PDF:
            if b"/Encrypt" in data:
                return EncryptionDetectionResult(
                    encrypted=True,
                    kind=EncryptionKind.PDF_ENCRYPTED,
                    reason="pdf_encrypt_dict_present",
                    flags=(RepresentationFlag.ENCRYPTED_OPAQUE,),
                )
            try:
                fitz: Any = importlib.import_module("fitz")
                doc = fitz.open(stream=data, filetype="pdf")
                try:
                    is_enc = bool(getattr(doc, "is_encrypted", False))
                    if is_enc:
                        return EncryptionDetectionResult(
                            encrypted=True,
                            kind=EncryptionKind.PDF_ENCRYPTED,
                            reason="pdf_pymupdf_is_encrypted",
                            flags=(RepresentationFlag.ENCRYPTED_OPAQUE,),
                        )
                finally:
                    doc.close()
            except Exception as exc:
                _LOGGER.debug("PDF fallback encryption check skipped: %s", type(exc).__name__)

        if data.startswith(_OLE2_MAGIC) and (
            _ENCRYPTED_PACKAGE_UTF16 in data
            or b"EncryptedPackage" in data
            or b"EncryptionInfo" in data
        ):
            return EncryptionDetectionResult(
                encrypted=True,
                kind=EncryptionKind.OOXML_OLE_ENCRYPTED,
                reason="ooxml_ole_encrypted_package",
                flags=(RepresentationFlag.ENCRYPTED_OPAQUE,),
            )

        if data[:2] == b"PK":
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as zf:
                    if any(bool(info.flag_bits & 0x1) for info in zf.infolist()):
                        return EncryptionDetectionResult(
                            encrypted=True,
                            kind=EncryptionKind.ZIP_ENCRYPTED,
                            reason="zip_encrypted_entry_flag_set",
                            flags=(RepresentationFlag.ENCRYPTED_OPAQUE,),
                        )
            except zipfile.BadZipFile:
                pass

        # Email / MIME inspection for S/MIME & PGP/MIME
        if (
            file_type == DocumentType.EML
            or b"Content-Type:" in data[:4096]
            or b"content-type:" in data[:4096].lower()
        ):
            try:
                msg = BytesParser(policy=email_policy.default).parsebytes(data)
                res = self._inspect_mime_encryption(msg)
                if res.kind != EncryptionKind.NONE:
                    return res
            except Exception as exc:
                _LOGGER.debug("MIME encryption check skipped: %s", type(exc).__name__)

        if b"-----BEGIN PGP MESSAGE-----" in data:
            return EncryptionDetectionResult(
                encrypted=True,
                kind=EncryptionKind.PGP_MIME,
                reason="pgp_ascii_armor_message",
                flags=(RepresentationFlag.ENCRYPTED_OPAQUE,),
            )

        return EncryptionDetectionResult(
            encrypted=False,
            kind=EncryptionKind.NONE,
            reason="plaintext_or_unencrypted",
        )

    def _inspect_mime_encryption(self, msg: Message) -> EncryptionDetectionResult:
        ctype = (msg.get_content_type() or "").lower()
        smime_type = msg.get_param("smime-type") or ""
        smime_type_str = str(smime_type).lower()

        if ctype in ("application/pkcs7-mime", "application/x-pkcs7-mime"):
            if "signed-data" in smime_type_str:
                return EncryptionDetectionResult(
                    encrypted=False,
                    kind=EncryptionKind.SMIME_SIGNED,
                    reason="smime_pkcs7_signed_data",
                    is_signed_only=True,
                )
            return EncryptionDetectionResult(
                encrypted=True,
                kind=EncryptionKind.SMIME_ENVELOPED,
                reason="smime_pkcs7_enveloped_data",
                flags=(RepresentationFlag.ENCRYPTED_OPAQUE,),
            )

        if ctype == "multipart/encrypted":
            proto = str(msg.get_param("protocol") or "").lower()
            if "pgp-encrypted" in proto:
                return EncryptionDetectionResult(
                    encrypted=True,
                    kind=EncryptionKind.PGP_MIME,
                    reason="pgp_mime_multipart_encrypted",
                    flags=(RepresentationFlag.ENCRYPTED_OPAQUE,),
                )
            return EncryptionDetectionResult(
                encrypted=True,
                kind=EncryptionKind.SMIME_ENVELOPED,
                reason="multipart_encrypted_mime",
                flags=(RepresentationFlag.ENCRYPTED_OPAQUE,),
            )

        if ctype == "multipart/signed":
            proto = str(msg.get_param("protocol") or "").lower()
            if "pkcs7-signature" in proto or "x-pkcs7-signature" in proto:
                return EncryptionDetectionResult(
                    encrypted=False,
                    kind=EncryptionKind.SMIME_SIGNED,
                    reason="smime_multipart_signed",
                    is_signed_only=True,
                )

        if msg.is_multipart():
            for part in msg.get_payload() or []:
                if isinstance(part, Message):
                    sub = self._inspect_mime_encryption(part)
                    if sub.kind != EncryptionKind.NONE:
                        return sub

        return EncryptionDetectionResult(
            encrypted=False,
            kind=EncryptionKind.NONE,
            reason="mime_unencrypted",
        )


def create_opaque_report(
    *,
    document_id: str,
    file_type: DocumentType,
    kind: EncryptionKind,
    reason: str,
) -> InspectionReport:
    """Emit a fail-closed ENCRYPTED_OPAQUE inspection report with zero plaintext content."""
    segment = Segment(
        segment_id=f"{document_id}:opaque:0",
        document_id=document_id,
        kind="encrypted_opaque",
        text=f"[ENCRYPTED_OPAQUE:{kind.value}] content not inspected ({reason})",
        location=SourceLocation(
            file_type=file_type,
            page=1,
            extra={"element_path": "/encrypted_opaque"},
        ),
        visibility=VisibilityStatus.HIDDEN,
        flags=frozenset({RepresentationFlag.ENCRYPTED_OPAQUE, RepresentationFlag.UNINSPECTED}),
        attributes={"encryption_kind": kind.value, "reason": reason},
    )
    return InspectionReport(
        document_id=document_id,
        file_type=file_type,
        segments=[segment],
        limitations=["Encrypted/opaque payload cannot be inspected without an authorized key."],
        stats={"encrypted_opaque": True, "encryption_kind": kind.value, "reason": reason},
        errors=[f"content not inspected: {kind.value} ({reason})"],
    )


# ---------------------------------------------------------------------------
# RFC 5652 DER ASN.1 TLV helpers for deterministic S/MIME signature verification
# ---------------------------------------------------------------------------


def _read_tlv(buf: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(buf):
        raise ValueError("Truncated DER buffer")
    tag = buf[offset]
    idx = offset + 1
    if idx >= len(buf):
        raise ValueError("Truncated DER length")
    first_len = buf[idx]
    idx += 1
    if first_len < 0x80:
        length = first_len
    else:
        num_bytes = first_len & 0x7F
        if num_bytes == 0 or idx + num_bytes > len(buf):
            raise ValueError("Unsupported indefinite or truncated DER length")
        length = int.from_bytes(buf[idx : idx + num_bytes], "big")
        idx += num_bytes
    end = idx + length
    if end > len(buf):
        raise ValueError("DER element overflows buffer")
    return tag, buf[idx:end], end


def _iter_tlvs(buf: bytes) -> list[tuple[int, bytes]]:
    items: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(buf):
        tag, val, pos = _read_tlv(buf, pos)
        items.append((tag, val))
    return items


def _decode_oid(raw_oid: bytes) -> str:
    if not raw_oid:
        return ""
    first = raw_oid[0]
    arcs = [first // 40, first % 40]
    val = 0
    for b in raw_oid[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(val)
            val = 0
    return ".".join(str(a) for a in arcs)


class SMIMEVerificationResult(BaseModel):
    """Outcome of S/MIME signature verification (identity authenticity ONLY)."""

    model_config = ConfigDict(frozen=True)

    valid: bool
    authenticated_sender: str | None = None
    signer_subject: str | None = None
    serial_number: str | None = None
    flags: tuple[RepresentationFlag, ...] = ()
    reason: str


class SMIMESignatureVerifier:
    """Verifies S/MIME signatures against an operator CA store.

    SECURITY BOUNDARY: valid sender authentication attaches AUTHENTICATED_SENDER
    for identity attribution ONLY and NEVER endorses message content for AUTHORITY args.
    """

    def __init__(
        self,
        *,
        trusted_ca_pems: Iterable[bytes] = (),
        allowed_signers: Iterable[str] | None = None,
        revoked_serials: Iterable[int] = (),
        audit_log: AuditLogProtocol | None = None,
    ) -> None:
        self._ca_pems = tuple(trusted_ca_pems)
        self._allowed_signers = (
            {s.strip().casefold() for s in allowed_signers if s.strip()}
            if allowed_signers is not None
            else None
        )
        self._revoked_serials = frozenset(revoked_serials)
        self._audit_log = audit_log

    def verify_eml(
        self,
        eml_bytes: bytes,
        *,
        document_id: str | None = None,
        actor: str = "smime_verifier",
        now: datetime | None = None,
    ) -> SMIMEVerificationResult:
        """Verify multipart/signed S/MIME message and return SMIMEVerificationResult."""
        check_now = (now or datetime.now(UTC)).astimezone(UTC)
        try:
            x509: Any = importlib.import_module("cryptography.x509")
            hashes: Any = importlib.import_module("cryptography.hazmat.primitives.hashes")
            asym_pad: Any = importlib.import_module(
                "cryptography.hazmat.primitives.asymmetric.padding"
            )
            ec_mod: Any = importlib.import_module("cryptography.hazmat.primitives.asymmetric.ec")
            rsa_mod: Any = importlib.import_module("cryptography.hazmat.primitives.asymmetric.rsa")
            pkcs7_mod: Any = importlib.import_module(
                "cryptography.hazmat.primitives.serialization.pkcs7"
            )
            oid_mod: Any = importlib.import_module("cryptography.x509.oid")
        except ImportError:
            return self._fail("cryptography_unavailable", document_id=document_id, actor=actor)

        ca_certs = [x509.load_pem_x509_certificate(pem) for pem in self._ca_pems]
        if not ca_certs:
            return self._fail("empty_trusted_ca_store", document_id=document_id, actor=actor)

        msg = BytesParser(policy=email_policy.default).parsebytes(eml_bytes)
        if msg.get_content_type().lower() != "multipart/signed":
            return self._fail("not_multipart_signed", document_id=document_id, actor=actor)

        parts = msg.get_payload()
        if not isinstance(parts, list) or len(parts) < 2:
            return self._fail("missing_signed_mime_parts", document_id=document_id, actor=actor)

        signed_part = parts[0]
        sig_part = parts[1]
        if not isinstance(signed_part, Message) or not isinstance(sig_part, Message):
            return self._fail("malformed_signed_mime_parts", document_id=document_id, actor=actor)

        sig_bytes = sig_part.get_payload(decode=True)
        if not isinstance(sig_bytes, bytes) or not sig_bytes:
            return self._fail("empty_pkcs7_signature", document_id=document_id, actor=actor)

        # Preserve raw signed body bytes directly from the multipart boundary when present
        signed_bytes = _extract_raw_signed_part(eml_bytes, msg.get_boundary())
        if signed_bytes is None:
            signed_bytes = signed_part.as_bytes()

        try:
            certs = list(pkcs7_mod.load_der_pkcs7_certificates(sig_bytes))
            if not certs:
                return self._fail("no_signer_cert_in_pkcs7", document_id=document_id, actor=actor)

            signer_infos = self._extract_signer_infos(sig_bytes)
            if not signer_infos:
                return self._fail("no_signer_info_in_pkcs7", document_id=document_id, actor=actor)

            signer_cert = certs[0]
            serial_num = int(signer_cert.serial_number)
            if serial_num in self._revoked_serials:
                return self._fail(
                    f"signer_cert_revoked:{serial_num}", document_id=document_id, actor=actor
                )

            if not (
                signer_cert.not_valid_before_utc <= check_now <= signer_cert.not_valid_after_utc
            ):
                return self._fail(
                    "signer_cert_expired_or_not_yet_valid", document_id=document_id, actor=actor
                )

            # Verify certificate chain to at least one trusted CA
            chained = False
            for ca in ca_certs:
                try:
                    signer_cert.verify_directly_issued_by(ca)
                    if ca.not_valid_before_utc <= check_now <= ca.not_valid_after_utc:
                        chained = True
                        break
                except Exception as exc:
                    _LOGGER.debug("CA candidate check failed: %s", type(exc).__name__)
            if not chained:
                return self._fail("signer_cert_untrusted_ca", document_id=document_id, actor=actor)

            # Extract RFC822 / Email address from signer cert
            signer_emails = self._extract_cert_emails(signer_cert, x509, oid_mod)
            if not signer_emails:
                return self._fail("signer_cert_missing_email", document_id=document_id, actor=actor)
            primary_email = signer_emails[0].casefold()
            if self._allowed_signers is not None and primary_email not in self._allowed_signers:
                return self._fail(
                    f"signer_not_allowlisted:{primary_email}",
                    document_id=document_id,
                    actor=actor,
                )

            info = signer_infos[0]
            signed_attrs_raw: bytes | None = info["signed_attrs_raw"]
            msg_digest_expected: bytes | None = info["message_digest"]
            signature_raw: bytes = info["signature"]

            if signed_attrs_raw is not None:
                computed_sha256 = hashlib.sha256(signed_bytes).digest()
                computed_crlf = hashlib.sha256(
                    signed_bytes.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
                ).digest()
                if msg_digest_expected not in (computed_sha256, computed_crlf):
                    return self._fail(
                        "smime_message_digest_mismatch", document_id=document_id, actor=actor
                    )
                # RFC 5652 Section 5.4: re-tag IMPLICIT [0] (0xA0) as EXPLICIT SET OF (0x31)
                data_to_verify = b"\x31" + signed_attrs_raw[1:]
            else:
                data_to_verify = signed_bytes

            pub = signer_cert.public_key()
            if isinstance(pub, rsa_mod.RSAPublicKey):
                pub.verify(signature_raw, data_to_verify, asym_pad.PKCS1v15(), hashes.SHA256())
            elif isinstance(pub, ec_mod.EllipticCurvePublicKey):
                pub.verify(signature_raw, data_to_verify, ec_mod.ECDSA(hashes.SHA256()))
            else:
                return self._fail(
                    "unsupported_signer_key_type", document_id=document_id, actor=actor
                )

            res = SMIMEVerificationResult(
                valid=True,
                authenticated_sender=primary_email,
                signer_subject=signer_cert.subject.rfc4514_string(),
                serial_number=hex(serial_num),
                reason="smime_signature_verified",
            )
            if self._audit_log is not None:
                self._audit_log.append(
                    event_type=AuditEventType.SMIME_VERIFIED,
                    actor=actor,
                    document_id=document_id,
                    payload={
                        "valid": True,
                        "authenticated_sender": primary_email,
                        "serial_number": res.serial_number,
                    },
                )
            return res
        except Exception as exc:
            return self._fail(
                f"smime_signature_invalid:{type(exc).__name__}",
                document_id=document_id,
                actor=actor,
            )

    def _fail(
        self,
        reason: str,
        *,
        document_id: str | None,
        actor: str,
    ) -> SMIMEVerificationResult:
        if self._audit_log is not None:
            self._audit_log.append(
                event_type=AuditEventType.SMIME_VERIFIED,
                actor=actor,
                document_id=document_id,
                payload={"valid": False, "reason": reason},
            )
        return SMIMEVerificationResult(
            valid=False,
            flags=(RepresentationFlag.SIGNATURE_INVALID,),
            reason=reason,
        )

    @staticmethod
    def _extract_cert_emails(cert: Any, x509_mod: Any, oid_mod: Any) -> list[str]:
        emails: list[str] = []
        with contextlib.suppress(Exception):
            san = cert.extensions.get_extension_for_class(x509_mod.SubjectAlternativeName).value
            for addr in san.get_values_for_type(x509_mod.RFC822Name):
                emails.append(str(addr).strip())
        for attr in cert.subject.get_attributes_for_oid(oid_mod.NameOID.EMAIL_ADDRESS):
            val = str(attr.value).strip()
            if val and val not in emails:
                emails.append(val)
        return emails

    @staticmethod
    def _extract_signer_infos(sig_der: bytes) -> list[dict[str, Any]]:
        tag, ci_body, _ = _read_tlv(sig_der, 0)
        if tag != 0x30:
            return []
        ci_items = _iter_tlvs(ci_body)
        if len(ci_items) < 2 or ci_items[1][0] != 0xA0:
            return []
        sd_tag, sd_body, _ = _read_tlv(ci_items[1][1], 0)
        if sd_tag != 0x30:
            return []
        sd_items = _iter_tlvs(sd_body)
        if not sd_items or sd_items[-1][0] != 0x31:
            return []

        results: list[dict[str, Any]] = []
        for si_tag, si_body in _iter_tlvs(sd_items[-1][1]):
            if si_tag != 0x30:
                continue
            pos = 0
            _, _, pos = _read_tlv(si_body, pos)  # version
            _, _, pos = _read_tlv(si_body, pos)  # sid
            _, _, pos = _read_tlv(si_body, pos)  # digestAlgorithm
            next_tag, next_val, next_pos = _read_tlv(si_body, pos)
            signed_attrs_raw: bytes | None = None
            msg_digest: bytes | None = None
            if next_tag == 0xA0:
                signed_attrs_raw = si_body[pos:next_pos]
                for attr_tag, attr_body in _iter_tlvs(next_val):
                    if attr_tag != 0x30:
                        continue
                    attr_items = _iter_tlvs(attr_body)
                    if len(attr_items) >= 2 and attr_items[0][0] == 0x06:
                        if _decode_oid(attr_items[0][1]) == _MESSAGE_DIGEST_OID:
                            val_set = _iter_tlvs(attr_items[1][1])
                            if val_set and val_set[0][0] == 0x04:
                                msg_digest = val_set[0][1]
                pos = next_pos
            _, _, pos = _read_tlv(si_body, pos)  # signatureAlgorithm
            sig_tag, sig_val, pos = _read_tlv(si_body, pos)
            if sig_tag == 0x04:
                results.append(
                    {
                        "signed_attrs_raw": signed_attrs_raw,
                        "message_digest": msg_digest,
                        "signature": sig_val,
                    }
                )
        return results


def _extract_raw_signed_part(eml_bytes: bytes, boundary: str | None) -> bytes | None:
    if not boundary:
        return None
    marker = b"--" + boundary.encode("latin-1", errors="ignore")
    chunks = eml_bytes.split(marker)
    if len(chunks) < 3:
        return None
    part = chunks[1]
    if part.startswith(b"\r\n"):
        part = part[2:]
    elif part.startswith(b"\n"):
        part = part[1:]
    if part.endswith(b"\r\n"):
        part = part[:-2]
    elif part.endswith(b"\n"):
        part = part[:-1]
    return part


class DecryptionOutcome(BaseModel):
    """Result of sandboxed authorized decryption; decrypted payloads ALWAYS stay UNTRUSTED."""

    model_config = ConfigDict(frozen=True)

    success: bool
    decrypted_bytes: bytes | None = None
    parent_document_id: str
    child_document_id: str
    encryption_kind: EncryptionKind
    flags: tuple[RepresentationFlag, ...] = ()
    reason: str
    rate_limited: bool = False
    depth: int = 0


class SandboxedDecryptor:
    """Authorized out-of-band decryptor enforcing rate limits, size/ratio caps, and zero leakage."""

    def __init__(
        self,
        *,
        key_provider: KeyProvider,
        audit_log: AuditLogProtocol | None = None,
        max_attempts_per_doc: int = 3,
        max_decompression_ratio: int = 50,
        max_decrypted_bytes: int = 20 * 1024 * 1024,
        max_nesting_depth: int = 3,
    ) -> None:
        self._key_provider = key_provider
        self._audit_log = audit_log
        self._max_attempts = max_attempts_per_doc
        self._max_ratio = max_decompression_ratio
        self._max_bytes = max_decrypted_bytes
        self._max_depth = max_nesting_depth
        self._failed_attempts: dict[str, int] = {}
        self._detector = EncryptionDetector()

    def decrypt(
        self,
        data: bytes,
        *,
        document_id: str,
        file_type: DocumentType | None = None,
        child_document_id: str | None = None,
        depth: int = 0,
        actor: str = "sandboxed_decryptor",
    ) -> DecryptionOutcome:
        """Attempt authorized decryption within bounds; failures emit ENCRYPTED_OPAQUE."""
        child_id = child_document_id or f"{document_id}:decrypted:{depth + 1}"
        if depth >= self._max_depth:
            return self._fail_closed(
                document_id=document_id,
                child_id=child_id,
                kind=EncryptionKind.NONE,
                reason=f"max_decryption_depth_exceeded:{depth}",
                depth=depth,
                actor=actor,
            )

        failures = self._failed_attempts.get(document_id, 0)
        if failures >= self._max_attempts:
            return self._fail_closed(
                document_id=document_id,
                child_id=child_id,
                kind=EncryptionKind.NONE,
                reason="decryption_rate_limited",
                rate_limited=True,
                depth=depth,
                actor=actor,
            )

        det = self._detector.detect(data, file_type=file_type)
        if not det.encrypted:
            return DecryptionOutcome(
                success=True,
                decrypted_bytes=data,
                parent_document_id=document_id,
                child_document_id=document_id,
                encryption_kind=det.kind,
                reason="not_encrypted",
                depth=depth,
            )

        if det.kind == EncryptionKind.SMIME_ENVELOPED:
            ident = self._key_provider.get_smime_identity(document_id)
            if ident is None:
                return self._fail_closed(
                    document_id=document_id,
                    child_id=child_id,
                    kind=det.kind,
                    reason="no_authorized_smime_key",
                    depth=depth,
                    actor=actor,
                )
            cert_pem, key_pem, pw = ident
            raw_secrets = [pw.reveal()] if pw is not None else []
            try:
                decrypted = _decrypt_smime_enveloped(
                    data, cert_pem=cert_pem, key_pem=key_pem, passphrase=pw
                )
            except Exception as exc:
                self._failed_attempts[document_id] = failures + 1
                msg = redact_secrets(type(exc).__name__, raw_secrets)
                return self._fail_closed(
                    document_id=document_id,
                    child_id=child_id,
                    kind=det.kind,
                    reason=f"smime_decryption_failed:{msg}",
                    depth=depth,
                    actor=actor,
                )
            return self._record_success(
                decrypted=decrypted,
                source_size=len(data),
                document_id=document_id,
                child_id=child_id,
                kind=det.kind,
                depth=depth,
                actor=actor,
                secrets_to_scrub=raw_secrets,
            )

        pw_obj = self._key_provider.get_passphrase(document_id)
        if pw_obj is None:
            return self._fail_closed(
                document_id=document_id,
                child_id=child_id,
                kind=det.kind,
                reason="no_authorized_passphrase",
                depth=depth,
                actor=actor,
            )

        secret_str = pw_obj.reveal()
        try:
            if det.kind == EncryptionKind.PDF_ENCRYPTED:
                decrypted = _decrypt_pdf_bytes(data, secret_str)
            elif det.kind == EncryptionKind.ZIP_ENCRYPTED:
                decrypted = _decrypt_zip_first_entry(
                    data,
                    secret_str,
                    max_ratio=self._max_ratio,
                    max_bytes=self._max_bytes,
                )
            else:
                return self._fail_closed(
                    document_id=document_id,
                    child_id=child_id,
                    kind=det.kind,
                    reason=f"unsupported_decrypt_kind:{det.kind.value}",
                    depth=depth,
                    actor=actor,
                )
        except Exception as exc:
            self._failed_attempts[document_id] = failures + 1
            safe_err = redact_secrets(f"{type(exc).__name__}: {exc}", [secret_str])
            return self._fail_closed(
                document_id=document_id,
                child_id=child_id,
                kind=det.kind,
                reason=f"wrong_key_or_corrupt:{safe_err}",
                depth=depth,
                actor=actor,
            )

        return self._record_success(
            decrypted=decrypted,
            source_size=len(data),
            document_id=document_id,
            child_id=child_id,
            kind=det.kind,
            depth=depth,
            actor=actor,
            secrets_to_scrub=[secret_str],
        )

    def _record_success(
        self,
        *,
        decrypted: bytes,
        source_size: int,
        document_id: str,
        child_id: str,
        kind: EncryptionKind,
        depth: int,
        actor: str,
        secrets_to_scrub: Iterable[str],
    ) -> DecryptionOutcome:
        if (
            len(decrypted) > self._max_bytes
            or len(decrypted) > max(source_size, 1024) * self._max_ratio
        ):
            return self._fail_closed(
                document_id=document_id,
                child_id=child_id,
                kind=kind,
                reason="decompression_ratio_or_size_limit_exceeded",
                depth=depth,
                actor=actor,
            )
        if self._audit_log is not None:
            self._audit_log.append(
                event_type=AuditEventType.DECRYPTION_SUCCEEDED,
                actor=actor,
                document_id=document_id,
                payload={
                    "parent_document_id": document_id,
                    "child_document_id": child_id,
                    "encryption_kind": kind.value,
                    "child_sha256": hashlib.sha256(decrypted).hexdigest(),
                    "operation": "decrypted_from",
                    "depth": depth + 1,
                },
            )
        return DecryptionOutcome(
            success=True,
            decrypted_bytes=decrypted,
            parent_document_id=document_id,
            child_document_id=child_id,
            encryption_kind=kind,
            reason=redact_secrets("decrypted_child_untrusted", secrets_to_scrub),
            depth=depth + 1,
        )

    def _fail_closed(
        self,
        *,
        document_id: str,
        child_id: str,
        kind: EncryptionKind,
        reason: str,
        depth: int,
        actor: str,
        rate_limited: bool = False,
    ) -> DecryptionOutcome:
        if self._audit_log is not None:
            self._audit_log.append(
                event_type=AuditEventType.DECRYPTION_FAILED,
                actor=actor,
                document_id=document_id,
                payload={
                    "encryption_kind": kind.value,
                    "reason": reason,
                    "rate_limited": rate_limited,
                    "depth": depth,
                },
            )
        return DecryptionOutcome(
            success=False,
            decrypted_bytes=None,
            parent_document_id=document_id,
            child_document_id=child_id,
            encryption_kind=kind,
            flags=(RepresentationFlag.ENCRYPTED_OPAQUE, RepresentationFlag.UNINSPECTED),
            reason=reason,
            rate_limited=rate_limited,
            depth=depth,
        )


def _decrypt_pdf_bytes(data: bytes, passphrase: str) -> bytes:
    fitz: Any = importlib.import_module("fitz")
    doc = fitz.open(stream=data, filetype="pdf")
    try:
        if doc.is_encrypted:
            ok = int(doc.authenticate(passphrase))
            if ok == 0:
                raise ValueError("Invalid PDF passphrase")
        out_bytes: bytes = doc.tobytes()
        return out_bytes
    finally:
        doc.close()


def _decrypt_zip_first_entry(
    data: bytes,
    passphrase: str,
    *,
    max_ratio: int,
    max_bytes: int,
) -> bytes:
    pwd_bytes = passphrase.encode("utf-8")
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        if not infos:
            raise ValueError("Empty encrypted archive")
        total_uncompressed = sum(i.file_size for i in infos)
        total_compressed = max(sum(i.compress_size for i in infos), len(data), 1)
        if total_uncompressed > max_bytes or total_uncompressed > total_compressed * max_ratio:
            raise ValueError("Encrypted archive exceeds decompression limit")
        first = infos[0]
        raw: bytes = zf.read(first.filename, pwd=pwd_bytes)
        if len(raw) > max_bytes:
            raise ValueError("Decrypted entry exceeds size cap")
        return raw


def _decrypt_smime_enveloped(
    data: bytes,
    *,
    cert_pem: bytes,
    key_pem: bytes,
    passphrase: SecretPassphrase | None,
) -> bytes:
    x509_mod: Any = importlib.import_module("cryptography.x509")
    ser: Any = importlib.import_module("cryptography.hazmat.primitives.serialization")
    pkcs7_mod: Any = importlib.import_module("cryptography.hazmat.primitives.serialization.pkcs7")
    cert = x509_mod.load_pem_x509_certificate(cert_pem)
    pw_bytes = passphrase.reveal().encode("utf-8") if passphrase is not None else None
    priv_key = ser.load_pem_private_key(key_pem, password=pw_bytes)
    text_str = data.decode("latin-1", errors="ignore")
    if (
        "Content-Type:" in text_str
        or "MIME-Version:" in text_str
        or "-----BEGIN PKCS7-----" in text_str
    ):
        with contextlib.suppress(Exception):
            decrypted: bytes = pkcs7_mod.pkcs7_decrypt_smime(data, cert, priv_key, [])
            return decrypted
    # Fallback DER extraction from PEM or base64 payload inside MIME
    msg = BytesParser(policy=email_policy.default).parsebytes(data)
    raw_der = msg.get_payload(decode=True)
    if isinstance(raw_der, bytes) and raw_der:
        decrypted_der: bytes = pkcs7_mod.pkcs7_decrypt_der(raw_der, cert, priv_key, [])
        return decrypted_der
    b64_clean = re.sub(r"-----[A-Z0-9 ]+-----|\s+", "", text_str)
    der_bytes = base64.b64decode(b64_clean)
    decrypted_pem_der: bytes = pkcs7_mod.pkcs7_decrypt_der(der_bytes, cert, priv_key, [])
    return decrypted_pem_der
