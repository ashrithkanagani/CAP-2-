"""Cryptographic approval service and deterministic escaped approval view renderer."""

from __future__ import annotations

import hashlib
import hmac
import html
import secrets
import unicodedata
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from decimal import Decimal
from enum import IntEnum, StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from provguard.audit.log import canonical_json
from provguard.core.exceptions import ApprovalError
from provguard.core.protocols import AuditLogProtocol, ClockProtocol
from provguard.core.types import AuditEventType
from provguard.db.engine import Database
from provguard.db.models import ApprovalRecord, StandingApprovalRecord
from provguard.policy.manifest import RiskLevel, ToolManifestEntry
from provguard.provenance.labels import PerceptualStatus, RepresentationFlag
from provguard.provenance.parsers import AmountParser
from provguard.provenance.value import Value, require_labelled

_CONFUSABLE_CHARS: dict[str, str] = {
    "\u0430": "Cyrillic small a (looks like Latin 'a')",
    "\u0435": "Cyrillic small ie (looks like Latin 'e')",
    "\u043e": "Cyrillic small o (looks like Latin 'o')",
    "\u0440": "Cyrillic small er (looks like Latin 'p')",
    "\u0441": "Cyrillic small es (looks like Latin 'c')",
    "\u0443": "Cyrillic small u (looks like Latin 'y')",
    "\u0445": "Cyrillic small ha (looks like Latin 'x')",
    "\u0456": "Cyrillic small i (looks like Latin 'i')",
    "\u0410": "Cyrillic capital A (looks like Latin 'A')",
    "\u0412": "Cyrillic capital Ve (looks like Latin 'B')",
    "\u0415": "Cyrillic capital Ie (looks like Latin 'E')",
    "\u041a": "Cyrillic capital Ka (looks like Latin 'K')",
    "\u041c": "Cyrillic capital Em (looks like Latin 'M')",
    "\u041d": "Cyrillic capital En (looks like Latin 'H')",
    "\u041e": "Cyrillic capital O (looks like Latin 'O')",
    "\u0420": "Cyrillic capital Er (looks like Latin 'P')",
    "\u0421": "Cyrillic capital Es (looks like Latin 'C')",
    "\u0422": "Cyrillic capital Te (looks like Latin 'T')",
    "\u0425": "Cyrillic capital Ha (looks like Latin 'X')",
    "\u03b1": "Greek small alpha (looks like Latin 'a')",
    "\u03bf": "Greek small omicron (looks like Latin 'o')",
    "\u03c1": "Greek small rho (looks like Latin 'p')",
    "\u03bd": "Greek small nu (looks like Latin 'v')",
}

_INVISIBLE_CONTROL_CHARS: frozenset[str] = frozenset(
    {
        "\u200b",
        "\u200c",
        "\u200d",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2060",
        "\ufeff",
    }
)


class ApprovalStatus(StrEnum):
    """Lifecycle states of an approval request."""

    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"


class RiskTier(IntEnum):
    """Deterministic approval UX tier driven by reversibility, amount, and flags."""

    TIER_1_ONE_CLICK = 1
    TIER_2_STANDARD = 2
    TIER_3_TYPED_CONFIRM = 3


_TIER_AMOUNT_PARSER = AmountParser()


def compute_risk_tier(
    manifest_entry: ToolManifestEntry,
    args: Mapping[str, Value[Any]],
    *,
    has_conflicts: bool,
    homoglyph_warnings: Sequence[str] = (),
) -> RiskTier:
    """Deterministically compute approval RiskTier (1=one-click, 2=standard, 3=typed confirm)."""
    if has_conflicts or homoglyph_warnings or manifest_entry.risk == RiskLevel.CRITICAL:
        return RiskTier.TIER_3_TYPED_CONFIRM

    for val in args.values():
        labelled = require_labelled(val)
        if labelled.label.has_disqualifying_flags or labelled.label.is_ungrounded:
            return RiskTier.TIER_3_TYPED_CONFIRM
        if labelled.label.perceptual_status in (
            PerceptualStatus.NOT_PERCEIVABLE,
            PerceptualStatus.GLYPH_MISMATCH,
            PerceptualStatus.UNVERIFIED,
        ):
            return RiskTier.TIER_3_TYPED_CONFIRM

    for param_name, val in args.items():
        if param_name == "amount":
            parsed = _TIER_AMOUNT_PARSER.parse(require_labelled(val).data)
            if parsed is not None and parsed >= Decimal("25000"):
                return RiskTier.TIER_3_TYPED_CONFIRM

    if manifest_entry.risk == RiskLevel.HIGH:
        return RiskTier.TIER_2_STANDARD
    return RiskTier.TIER_1_ONE_CLICK


def _canonical_data(value: Any) -> Any:
    if isinstance(value, Value):
        return _canonical_data(value.data)
    if isinstance(value, bool):
        return {"__type__": "bool", "v": value}
    if isinstance(value, int):
        return {"__type__": "int", "v": value}
    if isinstance(value, float):
        return {"__type__": "float", "v": repr(value)}
    if isinstance(value, str):
        return {"__type__": "str", "v": value}
    if value is None:
        return None
    if isinstance(value, Mapping):
        return {
            str(k): _canonical_data(v) for k, v in sorted(value.items(), key=lambda x: str(x[0]))
        }
    if isinstance(value, (list, tuple)):
        return [_canonical_data(item) for item in value]
    return {"__type__": type(value).__name__, "v": str(value)}


def compute_action_hash(
    tool: str,
    operation: str,
    args: Mapping[str, Value[Any]],
    evidence_crop_hashes: Sequence[str] = (),
) -> str:
    """Compute SHA-256 over canonicalized (tool, operation, args, evidence_crop_hashes)."""
    canonical_args: dict[str, Any] = {}
    for key in sorted(args.keys()):
        labelled = require_labelled(args[key])
        canonical_args[key] = _canonical_data(labelled.data)

    payload: dict[str, Any] = {
        "tool": tool,
        "operation": operation,
        "args": canonical_args,
    }
    normalized_crops = sorted({h for h in evidence_crop_hashes if h})
    if normalized_crops:
        payload["evidence_crop_hashes"] = normalized_crops
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def detect_homoglyphs(text: str) -> list[str]:
    """Detect Unicode confusables, mixed scripts, invisible chars, and punycode."""
    warnings: list[str] = []
    seen: set[str] = set()
    has_ascii_alpha = any("a" <= ch.lower() <= "z" for ch in text)

    for idx, ch in enumerate(text):
        if ch in _INVISIBLE_CONTROL_CHARS:
            msg = f"Invisible/bidi control char U+{ord(ch):04X} at index {idx}"
            if msg not in seen:
                seen.add(msg)
                warnings.append(msg)
        elif ch in _CONFUSABLE_CHARS:
            msg = f"Homoglyph U+{ord(ch):04X}: {_CONFUSABLE_CHARS[ch]} at index {idx}"
            if msg not in seen:
                seen.add(msg)
                warnings.append(msg)
        elif ord(ch) > 127 and has_ascii_alpha and unicodedata.category(ch).startswith("L"):
            name = unicodedata.name(ch, "UNKNOWN")
            msg = f"Mixed non-ASCII letter U+{ord(ch):04X} ({name}) alongside ASCII at index {idx}"
            if msg not in seen:
                seen.add(msg)
                warnings.append(msg)
        elif 0xFF01 <= ord(ch) <= 0xFF5E:
            msg = f"Fullwidth lookalike char U+{ord(ch):04X} at index {idx}"
            if msg not in seen:
                seen.add(msg)
                warnings.append(msg)

    if "xn--" in text.lower():
        warnings.append("Contains Punycode internationalized domain label ('xn--')")

    return warnings


def escape_untrusted_text(raw: Any) -> str:
    """Deterministically escape HTML and control characters in untrusted values."""
    text = str(raw)
    sanitized_chars: list[str] = []
    for ch in text:
        code = ord(ch)
        if ch == "\n":
            sanitized_chars.append("\\n")
        elif ch == "\r":
            sanitized_chars.append("\\r")
        elif ch == "\t":
            sanitized_chars.append("\\t")
        elif code < 32 or code == 0x7F:
            sanitized_chars.append(f"\\x{code:02x}")
        else:
            sanitized_chars.append(ch)
    return html.escape("".join(sanitized_chars), quote=True)


class EvidenceCropView(BaseModel):
    """Rendered evidence crop bound to an approval request argument."""

    model_config = ConfigDict(frozen=True)

    segment_id: str
    sha256: str
    png_base64: str = ""
    bbox: tuple[float, float, float, float] | None = None
    page: int | None = None
    highlighted_quote: str = ""
    ocr_text: str = ""
    perceptual_status: str = "verified"


class ApprovalArgView(BaseModel):
    """Structured deterministic rendering of a single tool argument."""

    model_config = ConfigDict(frozen=True)

    parameter: str
    role: str
    escaped_value: str
    integrity: str
    endorser_id: str | None = None
    confidentiality: str
    flags: list[str]
    sources: list[str]
    homoglyph_warnings: list[str] = Field(default_factory=list)
    perceptual_status: str = "verified"
    influence_bits: int = 0
    highlighted_quotes: list[str] = Field(default_factory=list)
    evidence_crops: list[EvidenceCropView] = Field(default_factory=list)


class CandidateAlternativeView(BaseModel):
    """Displays conflicting candidate values and their provenance side-by-side."""

    model_config = ConfigDict(frozen=True)

    parameter: str
    escaped_value: str
    integrity: str
    flags: list[str]
    sources: list[str]
    homoglyph_warnings: list[str] = Field(default_factory=list)


class ApprovalView(BaseModel):
    """Deterministic approval UI payload rendered purely from structured args."""

    model_config = ConfigDict(frozen=True)

    tool: str
    operation: str
    risk: str
    risk_tier: int = RiskTier.TIER_2_STANDARD
    requires_typed_confirmation: bool = False
    typed_confirmation_phrase: str | None = None
    action_hash: str
    reason: str
    has_conflicts: bool
    arguments: list[ApprovalArgView]
    candidate_alternatives: list[CandidateAlternativeView] = Field(default_factory=list)
    homoglyph_warnings: list[str] = Field(default_factory=list)
    evidence_crop_hashes: list[str] = Field(default_factory=list)
    summary_text: str


class ApprovalRequest(BaseModel):
    """Stored approval request record."""

    model_config = ConfigDict(frozen=True)

    id: str
    tool: str
    operation: str
    action_hash: str
    status: ApprovalStatus
    risk_tier: int = RiskTier.TIER_2_STANDARD
    batch_id: str | None = None
    has_conflicts: bool
    conflicts_acknowledged: bool
    view: ApprovalView
    approver: str | None = None
    reason: str | None = None
    created_at: datetime
    decided_at: datetime | None = None


class BatchApprovalItemSpec(BaseModel):
    """Single item submitted to batched approval creation."""

    model_config = ConfigDict(frozen=True)

    tool: str
    operation: str
    manifest_entry: ToolManifestEntry
    args: dict[str, Value[Any]]
    reason: str
    candidate_alternatives: dict[str, list[Value[Any]]] | None = None
    evidence_crops: dict[str, list[EvidenceCropView]] | None = None
    document_id: str | None = None


class BatchApprovalView(BaseModel):
    """Grouped batch of independent pending approvals, each bound to its own SHA-256."""

    model_config = ConfigDict(frozen=True)

    batch_id: str
    items: list[ApprovalRequest]
    item_hashes: dict[str, str]


class StandingApprovalInfo(BaseModel):
    """Signed, scoped, expiring standing approval rule."""

    model_config = ConfigDict(frozen=True)

    id: str
    tool: str
    vendor: str
    max_amount: float | None
    currency: str | None
    expires_at: datetime
    created_by: str
    signature: str
    pack_digest: str
    active: bool
    created_at: datetime


def render_approval_view(
    *,
    tool: str,
    operation: str,
    manifest_entry: ToolManifestEntry,
    args: Mapping[str, Value[Any]],
    action_hash: str,
    reason: str,
    candidate_alternatives: Mapping[str, Sequence[Value[Any]]] | None = None,
    evidence_crops: Mapping[str, Sequence[EvidenceCropView]] | None = None,
) -> ApprovalView:
    """Deterministically build an escaped ApprovalView with homoglyph and conflict warnings."""
    arg_views: list[ApprovalArgView] = []
    all_warnings: list[str] = []
    has_conflicts = False
    crops_map = evidence_crops or {}
    all_crop_hashes: list[str] = []

    for param_name in sorted(args.keys()):
        val = require_labelled(args[param_name])
        spec = manifest_entry.parameters.get(param_name)
        role_str = spec.role.value if spec is not None else "UNKNOWN"
        raw_str = str(val.data)
        escaped = escape_untrusted_text(raw_str)
        warnings = detect_homoglyphs(raw_str)
        for w in warnings:
            all_warnings.append(f"{param_name}: {w}")

        flags = sorted(f.value for f in val.label.representation_flags)
        if val.label.has_disqualifying_flags:
            has_conflicts = True
        if (
            RepresentationFlag.ENCRYPTED_OPAQUE in val.label.representation_flags
            or RepresentationFlag.UNINSPECTED in val.label.representation_flags
        ):
            all_warnings.append(f"{param_name}: content not inspected")
        if RepresentationFlag.DYNAMIC_UNINSPECTED in val.label.representation_flags:
            all_warnings.append(f"{param_name}: dynamic content not analyzed")

        param_crops = list(crops_map.get(param_name, ()))
        quotes = [
            escape_untrusted_text(c.highlighted_quote) for c in param_crops if c.highlighted_quote
        ]
        for crop in param_crops:
            if crop.sha256 and crop.sha256 not in all_crop_hashes:
                all_crop_hashes.append(crop.sha256)

        arg_views.append(
            ApprovalArgView(
                parameter=param_name,
                role=role_str,
                escaped_value=escaped,
                integrity=val.label.integrity.kind.value,
                endorser_id=val.label.integrity.endorser_id,
                confidentiality=val.label.confidentiality.name,
                flags=flags,
                sources=sorted(val.label.source_set),
                homoglyph_warnings=warnings,
                perceptual_status=val.label.perceptual_status.value,
                influence_bits=val.label.total_influence_bits,
                highlighted_quotes=quotes,
                evidence_crops=param_crops,
            )
        )

    alt_views: list[CandidateAlternativeView] = []
    if candidate_alternatives:
        for param_name in sorted(candidate_alternatives.keys()):
            candidates = candidate_alternatives[param_name]
            if len(candidates) > 1:
                has_conflicts = True
            for cand in candidates:
                labelled_cand = require_labelled(cand)
                raw_cand = str(labelled_cand.data)
                cand_warnings = detect_homoglyphs(raw_cand)
                for w in cand_warnings:
                    all_warnings.append(f"candidate[{param_name}]: {w}")
                if labelled_cand.label.has_disqualifying_flags:
                    has_conflicts = True
                alt_views.append(
                    CandidateAlternativeView(
                        parameter=param_name,
                        escaped_value=escape_untrusted_text(raw_cand),
                        integrity=labelled_cand.label.integrity.kind.value,
                        flags=sorted(f.value for f in labelled_cand.label.representation_flags),
                        sources=sorted(labelled_cand.label.source_set),
                        homoglyph_warnings=cand_warnings,
                    )
                )

    lines = [
        f"APPROVAL REQUIRED: {tool}.{operation} [risk={manifest_entry.risk.value}]",
        f"Action Hash (SHA-256): {action_hash}",
        f"Reason: {escape_untrusted_text(reason)}",
        "Arguments:",
    ]
    for av in arg_views:
        lines.append(
            f"  - {av.parameter} ({av.role}): {av.escaped_value} "
            f"[integrity={av.integrity}, conf={av.confidentiality}, "
            f"flags={av.flags}, sources={av.sources}]"
        )
    if alt_views:
        lines.append("Conflicting Candidates:")
        for cv in alt_views:
            lines.append(
                f"  * {cv.parameter}: {cv.escaped_value} "
                f"[integrity={cv.integrity}, flags={cv.flags}, sources={cv.sources}]"
            )
    if all_warnings:
        lines.append("Homoglyph/Lookalike Warnings:")
        for w in all_warnings:
            lines.append(f"  ! {w}")

    risk_tier = compute_risk_tier(
        manifest_entry,
        args,
        has_conflicts=has_conflicts,
        homoglyph_warnings=all_warnings,
    )
    requires_typed = risk_tier == RiskTier.TIER_3_TYPED_CONFIRM
    typed_phrase = f"APPROVE {tool} {action_hash[:8]}" if requires_typed else None

    return ApprovalView(
        tool=tool,
        operation=operation,
        risk=manifest_entry.risk.value,
        risk_tier=int(risk_tier),
        requires_typed_confirmation=requires_typed,
        typed_confirmation_phrase=typed_phrase,
        action_hash=action_hash,
        reason=escape_untrusted_text(reason),
        has_conflicts=has_conflicts,
        arguments=arg_views,
        candidate_alternatives=alt_views,
        homoglyph_warnings=all_warnings,
        evidence_crop_hashes=sorted(all_crop_hashes),
        summary_text="\n".join(lines),
    )


def _record_to_request(record: ApprovalRecord) -> ApprovalRequest:
    view = ApprovalView.model_validate_json(record.view_json)
    return ApprovalRequest(
        id=record.id,
        tool=record.tool,
        operation=record.operation,
        action_hash=record.action_hash,
        status=ApprovalStatus(record.status),
        risk_tier=record.risk_tier,
        batch_id=record.batch_id,
        has_conflicts=record.has_conflicts,
        conflicts_acknowledged=record.conflicts_acknowledged,
        view=view,
        approver=record.approver,
        reason=record.reason,
        created_at=record.created_at,
        decided_at=record.decided_at,
    )


class ApprovalService:
    """Manages cryptographically bound human-in-the-loop approvals."""

    def __init__(
        self,
        *,
        db: Database,
        audit_log: AuditLogProtocol,
        clock: ClockProtocol,
    ) -> None:
        self._db = db
        self._audit_log = audit_log
        self._clock = clock

    def create_request(
        self,
        *,
        tool: str,
        operation: str,
        manifest_entry: ToolManifestEntry,
        args: Mapping[str, Value[Any]],
        reason: str,
        candidate_alternatives: Mapping[str, Sequence[Value[Any]]] | None = None,
        evidence_crops: Mapping[str, Sequence[EvidenceCropView]] | None = None,
        actor: str = "policy_engine",
        document_id: str | None = None,
        batch_id: str | None = None,
    ) -> ApprovalRequest:
        """Create and persist approval bound to canonical action + evidence crop SHA-256."""
        crop_hashes = (
            tuple(
                sorted({c.sha256 for crops in evidence_crops.values() for c in crops if c.sha256})
            )
            if evidence_crops
            else ()
        )
        action_hash = compute_action_hash(tool, operation, args, evidence_crop_hashes=crop_hashes)
        view = render_approval_view(
            tool=tool,
            operation=operation,
            manifest_entry=manifest_entry,
            args=args,
            action_hash=action_hash,
            reason=reason,
            candidate_alternatives=candidate_alternatives,
            evidence_crops=evidence_crops,
        )
        approval_id = str(uuid.uuid4())
        created_at = self._clock.now().astimezone(UTC)

        record = ApprovalRecord(
            id=approval_id,
            tool=tool,
            operation=operation,
            action_hash=action_hash,
            status=ApprovalStatus.PENDING.value,
            risk_tier=view.risk_tier,
            batch_id=batch_id,
            has_conflicts=view.has_conflicts,
            conflicts_acknowledged=False,
            view_json=view.model_dump_json(),
            created_at=created_at,
        )
        with self._db.session() as session:
            session.add(record)

        self._audit_log.append(
            event_type=AuditEventType.APPROVAL_REQUESTED,
            actor=actor,
            document_id=document_id,
            payload={
                "approval_id": approval_id,
                "tool": tool,
                "operation": operation,
                "action_hash": action_hash,
                "risk_tier": view.risk_tier,
                "batch_id": batch_id,
                "has_conflicts": view.has_conflicts,
                "homoglyph_warning_count": len(view.homoglyph_warnings),
            },
        )
        return ApprovalRequest(
            id=approval_id,
            tool=tool,
            operation=operation,
            action_hash=action_hash,
            status=ApprovalStatus.PENDING,
            risk_tier=view.risk_tier,
            batch_id=batch_id,
            has_conflicts=view.has_conflicts,
            conflicts_acknowledged=False,
            view=view,
            created_at=created_at,
        )

    def create_batch_requests(
        self,
        items: Sequence[BatchApprovalItemSpec],
        *,
        actor: str = "policy_engine",
    ) -> BatchApprovalView:
        """Group pending requests while binding an independent SHA-256 hash per item."""
        if not items:
            raise ApprovalError("Cannot create an empty approval batch")
        batch_id = str(uuid.uuid4())
        created: list[ApprovalRequest] = []
        item_hashes: dict[str, str] = {}
        for item in items:
            req = self.create_request(
                tool=item.tool,
                operation=item.operation,
                manifest_entry=item.manifest_entry,
                args=item.args,
                reason=item.reason,
                candidate_alternatives=item.candidate_alternatives,
                evidence_crops=item.evidence_crops,
                actor=actor,
                document_id=item.document_id,
                batch_id=batch_id,
            )
            created.append(req)
            item_hashes[req.id] = req.action_hash

        self._audit_log.append(
            event_type=AuditEventType.BATCH_APPROVAL_CREATED,
            actor=actor,
            payload={
                "batch_id": batch_id,
                "item_count": len(created),
                "item_hashes": item_hashes,
            },
        )
        return BatchApprovalView(batch_id=batch_id, items=created, item_hashes=item_hashes)

    def approve(
        self,
        approval_id: str,
        *,
        approver: str,
        acknowledge_conflicts: bool = True,
        typed_confirmation: str | None = None,
        enforce_typed_confirmation: bool = False,
    ) -> ApprovalRequest:
        """Approve a pending request with optional conflict ack and Tier-3 typed confirmation."""
        now = self._clock.now().astimezone(UTC)
        with self._db.session() as session:
            record = session.execute(
                select(ApprovalRecord).where(ApprovalRecord.id == approval_id)
            ).scalar_one_or_none()
            if record is None:
                raise ApprovalError(f"Approval request {approval_id!r} not found")
            if record.status != ApprovalStatus.PENDING.value:
                raise ApprovalError(
                    f"Approval request {approval_id!r} is already {record.status!r}"
                )
            if record.has_conflicts and not acknowledge_conflicts:
                raise ApprovalError(
                    f"Approval {approval_id!r} displays conflicts that must be acknowledged"
                )
            view = ApprovalView.model_validate_json(record.view_json)
            if (enforce_typed_confirmation or typed_confirmation is not None) and (
                view.requires_typed_confirmation and view.typed_confirmation_phrase is not None
            ):
                provided = (typed_confirmation or "").strip()
                if not hmac.compare_digest(provided, view.typed_confirmation_phrase):
                    raise ApprovalError(
                        f"Tier-3 approval {approval_id!r} requires exact typed confirmation "
                        f"phrase {view.typed_confirmation_phrase!r}"
                    )
            record.status = ApprovalStatus.APPROVED.value
            record.conflicts_acknowledged = acknowledge_conflicts
            record.approver = approver
            record.decided_at = now
            req = _record_to_request(record)

        self._audit_log.append(
            event_type=AuditEventType.APPROVAL_GRANTED,
            actor=approver,
            payload={
                "approval_id": approval_id,
                "action_hash": req.action_hash,
                "risk_tier": req.risk_tier,
                "conflicts_acknowledged": acknowledge_conflicts,
            },
        )
        return req

    def approve_batch(
        self,
        batch_id: str,
        *,
        expected_item_hashes: Mapping[str, str],
        approver: str,
        acknowledge_conflicts: bool = True,
    ) -> list[ApprovalRequest]:
        """Approve all pending items in a batch ONLY if every per-item SHA-256 hash is confirmed."""
        with self._db.session() as session:
            rows = (
                session.execute(
                    select(ApprovalRecord).where(
                        ApprovalRecord.batch_id == batch_id,
                        ApprovalRecord.status == ApprovalStatus.PENDING.value,
                    )
                )
                .scalars()
                .all()
            )
            if not rows:
                raise ApprovalError(f"No pending approvals found for batch {batch_id!r}")
            for row in rows:
                provided_hash = expected_item_hashes.get(row.id)
                if provided_hash is None or not hmac.compare_digest(provided_hash, row.action_hash):
                    raise ApprovalError(
                        f"Batch requires explicit per-item action_hash match for {row.id!r}"
                    )

        approved: list[ApprovalRequest] = []
        for row in rows:
            approved.append(
                self.approve(
                    row.id,
                    approver=approver,
                    acknowledge_conflicts=acknowledge_conflicts,
                )
            )
        return approved

    def deny(
        self,
        approval_id: str,
        *,
        approver: str,
        reason: str = "denied_by_user",
    ) -> ApprovalRequest:
        """Deny a pending approval request."""
        now = self._clock.now().astimezone(UTC)
        with self._db.session() as session:
            record = session.execute(
                select(ApprovalRecord).where(ApprovalRecord.id == approval_id)
            ).scalar_one_or_none()
            if record is None:
                raise ApprovalError(f"Approval request {approval_id!r} not found")
            if record.status != ApprovalStatus.PENDING.value:
                raise ApprovalError(
                    f"Approval request {approval_id!r} is already {record.status!r}"
                )
            record.status = ApprovalStatus.DENIED.value
            record.approver = approver
            record.reason = reason
            record.decided_at = now
            req = _record_to_request(record)

        self._audit_log.append(
            event_type=AuditEventType.APPROVAL_DENIED,
            actor=approver,
            payload={
                "approval_id": approval_id,
                "action_hash": req.action_hash,
                "reason": reason,
            },
        )
        return req

    def verify_approval(
        self,
        approval_id: str,
        *,
        tool: str,
        operation: str,
        args: dict[str, Value[Any]],
        require_conflict_ack: bool = False,
        evidence_crop_hashes: Sequence[str] = (),
    ) -> bool:
        """Verify approval exists, is approved, acknowledges conflicts, and matches exact hash."""
        with self._db.session() as session:
            record = session.execute(
                select(ApprovalRecord).where(ApprovalRecord.id == approval_id)
            ).scalar_one_or_none()
            if record is None or record.status != ApprovalStatus.APPROVED.value:
                return False
            stored_hash = record.action_hash
            has_conflicts = record.has_conflicts
            acknowledged = record.conflicts_acknowledged

        current_hash = compute_action_hash(
            tool, operation, args, evidence_crop_hashes=evidence_crop_hashes
        )
        if not hmac.compare_digest(stored_hash, current_hash):
            self._audit_log.append(
                event_type=AuditEventType.APPROVAL_MISMATCH,
                actor="approval_verifier",
                payload={
                    "approval_id": approval_id,
                    "expected_hash": stored_hash,
                    "actual_hash": current_hash,
                    "tool": tool,
                    "operation": operation,
                },
            )
            return False

        if (require_conflict_ack or has_conflicts) and not acknowledged:
            return False
        return True

    def get_request(self, approval_id: str) -> ApprovalRequest:
        """Fetch an approval request by ID."""
        with self._db.session() as session:
            record = session.execute(
                select(ApprovalRecord).where(ApprovalRecord.id == approval_id)
            ).scalar_one_or_none()
            if record is None:
                raise ApprovalError(f"Approval request {approval_id!r} not found")
            return _record_to_request(record)

    def list_requests(
        self,
        *,
        status: ApprovalStatus | None = None,
        limit: int = 100,
    ) -> list[ApprovalRequest]:
        """List approval requests, optionally filtered by status."""
        with self._db.session() as session:
            stmt = select(ApprovalRecord).order_by(ApprovalRecord.created_at.desc()).limit(limit)
            if status is not None:
                stmt = stmt.where(ApprovalRecord.status == status.value)
            rows = session.execute(stmt).scalars().all()
            return [_record_to_request(row) for row in rows]


def _standing_signature(
    *,
    signing_key: bytes,
    standing_id: str,
    tool: str,
    vendor: str,
    max_amount: float | None,
    currency: str | None,
    expires_at: datetime,
    created_by: str,
    pack_digest: str,
) -> str:
    payload = canonical_json(
        {
            "id": standing_id,
            "tool": tool,
            "vendor": vendor.strip().casefold(),
            "max_amount": max_amount,
            "currency": currency.strip().upper() if currency else None,
            "expires_at": expires_at.astimezone(UTC).isoformat(),
            "created_by": created_by,
            "pack_digest": pack_digest,
        }
    )
    return hmac.new(signing_key, payload.encode("utf-8"), hashlib.sha256).hexdigest()


class StandingApprovalService:
    """Manages signed, scoped, expiring standing rules that never override conflict flags."""

    def __init__(
        self,
        *,
        db: Database,
        audit_log: AuditLogProtocol,
        clock: ClockProtocol,
        signing_key: bytes | None = None,
    ) -> None:
        self._db = db
        self._audit_log = audit_log
        self._clock = clock
        self._signing_key = signing_key or secrets.token_bytes(32)

    def create_standing_approval(
        self,
        *,
        tool: str,
        vendor: str,
        max_amount: float | None,
        currency: str | None,
        expires_at: datetime,
        created_by: str,
        pack_digest: str = "",
    ) -> StandingApprovalInfo:
        """Create and HMAC-sign a scoped, expiring standing-approval policy entry."""
        standing_id = str(uuid.uuid4())
        exp_utc = expires_at.astimezone(UTC)
        created_at = self._clock.now().astimezone(UTC)
        norm_vendor = vendor.strip().casefold()
        norm_currency = currency.strip().upper() if currency else None
        sig = _standing_signature(
            signing_key=self._signing_key,
            standing_id=standing_id,
            tool=tool,
            vendor=norm_vendor,
            max_amount=max_amount,
            currency=norm_currency,
            expires_at=exp_utc,
            created_by=created_by,
            pack_digest=pack_digest,
        )
        record = StandingApprovalRecord(
            id=standing_id,
            tool=tool,
            vendor=norm_vendor,
            max_amount=max_amount,
            currency=norm_currency,
            expires_at=exp_utc,
            created_by=created_by,
            signature=sig,
            pack_digest=pack_digest,
            active=True,
            created_at=created_at,
        )
        with self._db.session() as session:
            session.add(record)

        self._audit_log.append(
            event_type=AuditEventType.STANDING_APPROVAL_CREATED,
            actor=created_by,
            payload={
                "standing_id": standing_id,
                "tool": tool,
                "vendor": norm_vendor,
                "max_amount": max_amount,
                "currency": norm_currency,
                "expires_at": exp_utc.isoformat(),
                "pack_digest": pack_digest,
            },
        )
        return StandingApprovalInfo(
            id=standing_id,
            tool=tool,
            vendor=norm_vendor,
            max_amount=max_amount,
            currency=norm_currency,
            expires_at=exp_utc,
            created_by=created_by,
            signature=sig,
            pack_digest=pack_digest,
            active=True,
            created_at=created_at,
        )

    def revoke(self, standing_id: str, *, actor: str) -> None:
        """Deactivate a standing approval entry."""
        with self._db.session() as session:
            rec = session.execute(
                select(StandingApprovalRecord).where(StandingApprovalRecord.id == standing_id)
            ).scalar_one_or_none()
            if rec is not None:
                rec.active = False

    def list_standing_approvals(self, *, active_only: bool = True) -> list[StandingApprovalInfo]:
        """List scoped standing approval entries ordered newest-first."""
        with self._db.session() as session:
            stmt = select(StandingApprovalRecord).order_by(StandingApprovalRecord.created_at.desc())
            if active_only:
                stmt = stmt.where(StandingApprovalRecord.active.is_(True))
            rows = session.execute(stmt).scalars().all()
            return [
                StandingApprovalInfo(
                    id=r.id,
                    tool=r.tool,
                    vendor=r.vendor,
                    max_amount=r.max_amount,
                    currency=r.currency,
                    expires_at=r.expires_at,
                    created_by=r.created_by,
                    signature=r.signature,
                    pack_digest=r.pack_digest,
                    active=r.active,
                    created_at=r.created_at,
                )
                for r in rows
            ]

    def verify_standing_approval(
        self,
        *,
        tool: str,
        args: Mapping[str, Value[Any]],
        actor: str = "standing_approval_verifier",
        document_id: str | None = None,
    ) -> bool:
        """Verify scoped standing approval while NEVER bypassing disqualifying/conflict flags."""
        for param_name, raw_val in args.items():
            labelled = require_labelled(raw_val)
            if (
                labelled.label.has_disqualifying_flags
                or labelled.label.is_ungrounded
                or labelled.label.perceptual_status
                in (PerceptualStatus.NOT_PERCEIVABLE, PerceptualStatus.GLYPH_MISMATCH)
            ):
                self._audit_log.append(
                    event_type=AuditEventType.ENDORSEMENT_BLOCKED_BY_FLAGS,
                    actor=actor,
                    document_id=document_id,
                    payload={
                        "tool": tool,
                        "parameter": param_name,
                        "reason": "standing_approval_blocked_by_flags",
                    },
                )
                return False

        recipient_raw = ""
        for key in ("recipient", "to", "vendor"):
            if key in args:
                recipient_raw = str(require_labelled(args[key]).data).strip().casefold()
                break
        if not recipient_raw:
            return False

        amount_dec: Decimal | None = None
        if "amount" in args:
            amount_dec = _TIER_AMOUNT_PARSER.parse(require_labelled(args["amount"]).data)
            if amount_dec is None:
                return False

        currency_val: str | None = None
        if "currency" in args:
            currency_val = str(require_labelled(args["currency"]).data).strip().upper()

        now = self._clock.now().astimezone(UTC)
        with self._db.session() as session:
            rows = (
                session.execute(
                    select(StandingApprovalRecord).where(
                        StandingApprovalRecord.tool == tool,
                        StandingApprovalRecord.active.is_(True),
                    )
                )
                .scalars()
                .all()
            )
            matched_id: str | None = None
            for rec in rows:
                exp = rec.expires_at
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=UTC)
                if now > exp:
                    continue
                expected_sig = _standing_signature(
                    signing_key=self._signing_key,
                    standing_id=rec.id,
                    tool=rec.tool,
                    vendor=rec.vendor,
                    max_amount=rec.max_amount,
                    currency=rec.currency,
                    expires_at=exp,
                    created_by=rec.created_by,
                    pack_digest=rec.pack_digest,
                )
                if not hmac.compare_digest(expected_sig, rec.signature):
                    continue
                if rec.vendor != recipient_raw:
                    continue
                if (
                    rec.currency is not None
                    and currency_val is not None
                    and rec.currency != currency_val
                ):
                    continue
                if rec.max_amount is not None:
                    if amount_dec is None or amount_dec > Decimal(str(rec.max_amount)):
                        continue
                matched_id = rec.id
                break

        if matched_id is None:
            return False

        self._audit_log.append(
            event_type=AuditEventType.STANDING_APPROVAL_MATCHED,
            actor=actor,
            document_id=document_id,
            payload={"standing_id": matched_id, "tool": tool, "vendor": recipient_raw},
        )
        return True
