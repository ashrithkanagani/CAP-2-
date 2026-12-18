"""Provenance labels and algebraic security lattice for ProvGuard."""

from __future__ import annotations

from collections.abc import Iterable
from enum import IntEnum, StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from provguard.core.exceptions import MissingProvenanceError


class IntegrityKind(StrEnum):
    """Integrity classification in the provenance lattice."""

    TRUSTED_SYSTEM = "trusted_system"
    TRUSTED_USER = "trusted_user"
    ENDORSED = "endorsed"
    UNTRUSTED = "untrusted"


class ConfidentialityLevel(IntEnum):
    """Total order of confidentiality levels (PUBLIC < INTERNAL < CONFIDENTIAL < RESTRICTED)."""

    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3


class RepresentationFlag(StrEnum):
    """Adverse or suspicious representation markers discovered during format inspection."""

    HIDDEN = "hidden"
    LOW_CONTRAST = "low_contrast"
    OFFPAGE = "offpage"
    CONFLICTING_REPRESENTATIONS = "conflicting_representations"
    LOW_OCR_CONF = "low_ocr_conf"
    LOW_ASR_CONF = "low_asr_conf"
    UNGROUNDED = "ungrounded"
    TINY_TEXT = "tiny_text"
    LOW_CONFIDENCE_ASR = "low_confidence_asr"
    NEAR_SILENT = "near_silent"
    ULTRASONIC_BAND = "ultrasonic_band"
    DYNAMIC_INJECTED = "dynamic_injected"
    UNINSPECTED = "uninspected"
    DYNAMIC_UNINSPECTED = "dynamic_uninspected"
    ENCRYPTED_OPAQUE = "encrypted_opaque"
    SIGNATURE_INVALID = "signature_invalid"


class SelectionInfluence(BaseModel):
    """Quantifies selection-channel information leakage from choosing among candidates."""

    model_config = ConfigDict(frozen=True)

    selection_id: str = Field(min_length=1)
    bits: int = Field(ge=0)
    candidate_sources: frozenset[str] = frozenset()


class PerceptualStatus(StrEnum):
    """Total-ordered perceptual verification lattice (higher = less perceivable / higher risk)."""

    VERIFIED = "verified"
    STRUCTURAL = "structural"
    UNVERIFIED = "unverified"
    GLYPH_MISMATCH = "glyph_mismatch"
    NOT_PERCEIVABLE = "not_perceivable"


_PERCEPTUAL_RANK: dict[PerceptualStatus, int] = {
    PerceptualStatus.VERIFIED: 0,
    PerceptualStatus.STRUCTURAL: 1,
    PerceptualStatus.UNVERIFIED: 2,
    PerceptualStatus.GLYPH_MISMATCH: 3,
    PerceptualStatus.NOT_PERCEIVABLE: 4,
}


def perceptual_leq(a: PerceptualStatus, b: PerceptualStatus) -> bool:
    """Return True iff a <= b in the perceptual verification semilattice."""
    return _PERCEPTUAL_RANK[a] <= _PERCEPTUAL_RANK[b]


def join_perceptual_status(a: PerceptualStatus, b: PerceptualStatus) -> PerceptualStatus:
    """Compute worst-case lattice join across two perceptual statuses."""
    return a if _PERCEPTUAL_RANK[a] >= _PERCEPTUAL_RANK[b] else b


DISQUALIFYING_ENDORSEMENT_FLAGS: frozenset[RepresentationFlag] = frozenset(
    {
        RepresentationFlag.HIDDEN,
        RepresentationFlag.LOW_CONTRAST,
        RepresentationFlag.OFFPAGE,
        RepresentationFlag.CONFLICTING_REPRESENTATIONS,
        RepresentationFlag.DYNAMIC_INJECTED,
        RepresentationFlag.UNINSPECTED,
        RepresentationFlag.DYNAMIC_UNINSPECTED,
        RepresentationFlag.ENCRYPTED_OPAQUE,
    }
)


class Integrity(BaseModel):
    """Immutable integrity component forming a join-semilattice."""

    model_config = ConfigDict(frozen=True)

    kind: IntegrityKind
    source_ids: frozenset[str] = frozenset()
    endorser_id: str | None = None

    @model_validator(mode="after")
    def _validate_invariants(self) -> Integrity:
        if self.kind in (IntegrityKind.TRUSTED_SYSTEM, IntegrityKind.TRUSTED_USER):
            if self.source_ids:
                raise ValueError(f"{self.kind.value} cannot carry untrusted source_ids")
            if self.endorser_id is not None:
                raise ValueError(f"{self.kind.value} cannot carry an endorser_id")
        elif self.kind == IntegrityKind.ENDORSED:
            if not self.endorser_id:
                raise ValueError("ENDORSED integrity requires a non-empty endorser_id")
            if not self.source_ids:
                raise ValueError("ENDORSED integrity requires non-empty from_sources")
        elif self.kind == IntegrityKind.UNTRUSTED:
            if self.endorser_id is not None:
                raise ValueError("UNTRUSTED integrity cannot carry an endorser_id")
        return self

    @classmethod
    def trusted_system(cls) -> Integrity:
        """Create TRUSTED_SYSTEM integrity."""
        return cls(kind=IntegrityKind.TRUSTED_SYSTEM)

    @classmethod
    def trusted_user(cls) -> Integrity:
        """Create TRUSTED_USER integrity."""
        return cls(kind=IntegrityKind.TRUSTED_USER)

    @classmethod
    def untrusted(cls, source_ids: Iterable[str]) -> Integrity:
        """Create UNTRUSTED integrity backed by segment source IDs."""
        return cls(kind=IntegrityKind.UNTRUSTED, source_ids=frozenset(source_ids))

    @classmethod
    def endorsed(cls, endorser_id: str, from_sources: Iterable[str]) -> Integrity:
        """Create ENDORSED integrity produced by a deterministic validator."""
        return cls(
            kind=IntegrityKind.ENDORSED,
            endorser_id=endorser_id,
            source_ids=frozenset(from_sources),
        )

    @property
    def is_trusted(self) -> bool:
        """Return True only for TRUSTED_SYSTEM or TRUSTED_USER."""
        return self.kind in (IntegrityKind.TRUSTED_SYSTEM, IntegrityKind.TRUSTED_USER)

    def leq(self, other: Integrity) -> bool:
        """Return True iff self <= other in the integrity partial order (lower = more trusted)."""
        if self == other:
            return True
        if self.kind == IntegrityKind.TRUSTED_SYSTEM:
            return True
        if self.kind == IntegrityKind.TRUSTED_USER:
            return other.kind != IntegrityKind.TRUSTED_SYSTEM
        if self.kind == IntegrityKind.ENDORSED:
            return other.kind == IntegrityKind.UNTRUSTED and self.source_ids <= other.source_ids
        # self.kind == UNTRUSTED
        return other.kind == IntegrityKind.UNTRUSTED and self.source_ids <= other.source_ids

    def join(self, other: Integrity) -> Integrity:
        """Compute the least upper bound (most restrictive/tainted) of two integrity values."""
        if self == other:
            return self
        if self.kind == IntegrityKind.TRUSTED_SYSTEM:
            return other
        if other.kind == IntegrityKind.TRUSTED_SYSTEM:
            return self
        if self.kind == IntegrityKind.TRUSTED_USER:
            return other
        if other.kind == IntegrityKind.TRUSTED_USER:
            return self
        # Distinct ENDORSED values or any UNTRUSTED collapse monotonically to UNTRUSTED
        # over the union of source_ids so combined values cannot launder endorsement.
        return Integrity.untrusted(self.source_ids | other.source_ids)


class Label(BaseModel):
    """Immutable information-flow label attached to every runtime value."""

    model_config = ConfigDict(frozen=True)

    integrity: Integrity
    confidentiality: ConfidentialityLevel = ConfidentialityLevel.PUBLIC
    representation_flags: frozenset[RepresentationFlag] = frozenset()
    source_set: frozenset[str] = frozenset()
    influence: frozenset[SelectionInfluence] = frozenset()
    perceptual_status: PerceptualStatus = PerceptualStatus.VERIFIED
    authenticated_senders: frozenset[str] = frozenset()

    @model_validator(mode="after")
    def _validate_source_subset(self) -> Label:
        if not self.integrity.source_ids <= self.source_set:
            missing = sorted(self.integrity.source_ids - self.source_set)
            raise ValueError(
                f"integrity.source_ids must be a subset of source_set; missing {missing}"
            )
        return self

    @classmethod
    def trusted_system(
        cls,
        *,
        confidentiality: ConfidentialityLevel = ConfidentialityLevel.PUBLIC,
        source_set: Iterable[str] = (),
        influence: Iterable[SelectionInfluence] = (),
        perceptual_status: PerceptualStatus = PerceptualStatus.VERIFIED,
        authenticated_senders: Iterable[str] = (),
    ) -> Label:
        """Construct a TRUSTED_SYSTEM label."""
        return cls(
            integrity=Integrity.trusted_system(),
            confidentiality=confidentiality,
            source_set=frozenset(source_set),
            influence=frozenset(influence),
            perceptual_status=perceptual_status,
            authenticated_senders=frozenset(authenticated_senders),
        )

    @classmethod
    def trusted_user(
        cls,
        *,
        confidentiality: ConfidentialityLevel = ConfidentialityLevel.PUBLIC,
        source_set: Iterable[str] = (),
        influence: Iterable[SelectionInfluence] = (),
        perceptual_status: PerceptualStatus = PerceptualStatus.VERIFIED,
        authenticated_senders: Iterable[str] = (),
    ) -> Label:
        """Construct a TRUSTED_USER label."""
        return cls(
            integrity=Integrity.trusted_user(),
            confidentiality=confidentiality,
            source_set=frozenset(source_set),
            influence=frozenset(influence),
            perceptual_status=perceptual_status,
            authenticated_senders=frozenset(authenticated_senders),
        )

    @classmethod
    def untrusted(
        cls,
        source_ids: Iterable[str],
        *,
        confidentiality: ConfidentialityLevel = ConfidentialityLevel.PUBLIC,
        representation_flags: Iterable[RepresentationFlag] = (),
        extra_sources: Iterable[str] = (),
        influence: Iterable[SelectionInfluence] = (),
        perceptual_status: PerceptualStatus = PerceptualStatus.VERIFIED,
        authenticated_senders: Iterable[str] = (),
    ) -> Label:
        """Construct an UNTRUSTED label from segment IDs and optional flags."""
        src = frozenset(source_ids)
        return cls(
            integrity=Integrity.untrusted(src),
            confidentiality=confidentiality,
            representation_flags=frozenset(representation_flags),
            source_set=src | frozenset(extra_sources),
            influence=frozenset(influence),
            perceptual_status=perceptual_status,
            authenticated_senders=frozenset(authenticated_senders),
        )

    @classmethod
    def endorsed(
        cls,
        endorser_id: str,
        from_sources: Iterable[str],
        *,
        confidentiality: ConfidentialityLevel = ConfidentialityLevel.PUBLIC,
        representation_flags: Iterable[RepresentationFlag] = (),
        extra_sources: Iterable[str] = (),
        influence: Iterable[SelectionInfluence] = (),
        perceptual_status: PerceptualStatus = PerceptualStatus.VERIFIED,
        authenticated_senders: Iterable[str] = (),
    ) -> Label:
        """Construct an ENDORSED label preserving confidentiality, flags, and sources."""
        src = frozenset(from_sources)
        return cls(
            integrity=Integrity.endorsed(endorser_id, src),
            confidentiality=confidentiality,
            representation_flags=frozenset(representation_flags),
            source_set=src | frozenset(extra_sources),
            influence=frozenset(influence),
            perceptual_status=perceptual_status,
            authenticated_senders=frozenset(authenticated_senders),
        )

    @property
    def has_disqualifying_flags(self) -> bool:
        """True if flags prevent silent endorsement for AUTHORITY parameters."""
        return bool(self.representation_flags & DISQUALIFYING_ENDORSEMENT_FLAGS)

    @property
    def is_authenticated_sender(self) -> bool:
        """True if S/MIME signature verification authenticated sender identity.

        Sender identity authentication NEVER implies content endorsement for AUTHORITY args.
        """
        return (
            bool(self.authenticated_senders)
            and RepresentationFlag.SIGNATURE_INVALID not in self.representation_flags
        )

    @property
    def authenticated_sender(self) -> str | None:
        """Return single verified sender identity when unambiguous and valid."""
        if not self.is_authenticated_sender or len(self.authenticated_senders) != 1:
            return None
        return next(iter(self.authenticated_senders))

    @property
    def is_ungrounded(self) -> bool:
        """True if grounding failed and the label fell back to join-all + UNGROUNDED."""
        return RepresentationFlag.UNGROUNDED in self.representation_flags

    @property
    def total_influence_bits(self) -> int:
        """Sum of selection influence bits across distinct selection_ids."""
        by_id: dict[str, int] = {}
        for item in self.influence:
            prev = by_id.get(item.selection_id, 0)
            if item.bits > prev:
                by_id[item.selection_id] = item.bits
        return sum(by_id.values())

    def leq(self, other: Label) -> bool:
        """Return True iff self <= other across all lattice dimensions."""
        return (
            self.integrity.leq(other.integrity)
            and self.confidentiality <= other.confidentiality
            and self.representation_flags <= other.representation_flags
            and self.source_set <= other.source_set
            and self.influence <= other.influence
            and perceptual_leq(self.perceptual_status, other.perceptual_status)
            and self.authenticated_senders <= other.authenticated_senders
        )

    def join(self, other: Label) -> Label:
        """Compute the lattice join (least upper bound) of self and other."""
        return Label(
            integrity=self.integrity.join(other.integrity),
            confidentiality=max(self.confidentiality, other.confidentiality),
            representation_flags=self.representation_flags | other.representation_flags,
            source_set=self.source_set | other.source_set,
            influence=self.influence | other.influence,
            perceptual_status=join_perceptual_status(
                self.perceptual_status, other.perceptual_status
            ),
            authenticated_senders=self.authenticated_senders | other.authenticated_senders,
        )


def join_labels(labels: Iterable[Label]) -> Label:
    """Join a non-empty collection of labels; fails closed if empty."""
    iterator = iter(labels)
    try:
        acc = next(iterator)
    except StopIteration as exc:
        raise MissingProvenanceError(
            "Cannot join empty label set; provenance is required (fail-closed)"
        ) from exc
    for label in iterator:
        acc = acc.join(label)
    return acc


def can_authorize_without_approval(
    label: Label | None,
    *,
    role: Literal["AUTHORITY", "CONTENT", "SELECTOR"] = "AUTHORITY",
) -> bool:
    """Deterministic label-level check matching ProvGuard policy semantics.

    Missing labels always fail closed (False).
    """
    if label is None:
        return False
    if role == "CONTENT":
        return True
    if role == "SELECTOR":
        return not label.has_disqualifying_flags and label.integrity.kind != IntegrityKind.UNTRUSTED
    # AUTHORITY
    if label.integrity.is_trusted:
        return not label.has_disqualifying_flags
    if label.integrity.kind == IntegrityKind.ENDORSED:
        return not label.has_disqualifying_flags
    return False
