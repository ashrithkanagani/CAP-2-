"""Immutable Value[T] wrapper pairing runtime data with its provenance Label."""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from typing import Any, Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field

from provguard.core.exceptions import MissingProvenanceError, ProvenanceViolationError
from provguard.provenance.labels import (
    ConfidentialityLevel,
    Integrity,
    IntegrityKind,
    Label,
    PerceptualStatus,
    RepresentationFlag,
    SelectionInfluence,
    join_labels,
)

T = TypeVar("T")
U = TypeVar("U")


class Value(BaseModel, Generic[T]):
    """Immutable value carrying a provenance Label and parent DAG references."""

    model_config = ConfigDict(frozen=True)

    value_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    data: T
    label: Label
    parent_ids: tuple[str, ...] = ()
    operation: str = "origin"

    @staticmethod
    def trusted_system(
        data: U,
        *,
        confidentiality: ConfidentialityLevel = ConfidentialityLevel.PUBLIC,
        operation: str = "system_literal",
    ) -> Value[U]:
        """Construct a TRUSTED_SYSTEM value."""
        return Value(
            data=data,
            label=Label.trusted_system(confidentiality=confidentiality),
            operation=operation,
        )

    @staticmethod
    def trusted_user(
        data: U,
        *,
        confidentiality: ConfidentialityLevel = ConfidentialityLevel.PUBLIC,
        source_id: str | None = None,
        operation: str = "user_input",
    ) -> Value[U]:
        """Construct a TRUSTED_USER value."""
        sources = (source_id,) if source_id is not None else ()
        return Value(
            data=data,
            label=Label.trusted_user(confidentiality=confidentiality, source_set=sources),
            operation=operation,
        )

    @staticmethod
    def untrusted(
        data: U,
        source_ids: Iterable[str],
        *,
        confidentiality: ConfidentialityLevel = ConfidentialityLevel.PUBLIC,
        representation_flags: Iterable[RepresentationFlag] = (),
        influence: Iterable[SelectionInfluence] = (),
        perceptual_status: PerceptualStatus = PerceptualStatus.VERIFIED,
        authenticated_senders: Iterable[str] = (),
        operation: str = "untrusted_input",
    ) -> Value[U]:
        """Construct an UNTRUSTED value backed by segment source IDs."""
        return Value(
            data=data,
            label=Label.untrusted(
                source_ids=source_ids,
                confidentiality=confidentiality,
                representation_flags=representation_flags,
                influence=influence,
                perceptual_status=perceptual_status,
                authenticated_senders=authenticated_senders,
            ),
            operation=operation,
        )


def require_labelled(obj: Any) -> Value[Any]:
    """Fail closed if a runtime object is not a labelled Value instance."""
    if not isinstance(obj, Value):
        raise MissingProvenanceError(
            f"Expected labelled Value[T], got unlabelled {type(obj).__name__}"
        )
    return obj


def derive_value(
    data: U,
    parents: Iterable[Value[Any]],
    *,
    operation: str = "derive",
    extra_label: Label | None = None,
) -> Value[U]:
    """Create a derived Value[U] whose label is the lattice join of all parent labels."""
    parent_list = [require_labelled(p) for p in parents]
    labels = [p.label for p in parent_list]
    if extra_label is not None:
        labels.append(extra_label)

    joined_label = join_labels(labels)
    parent_ids = tuple(p.value_id for p in parent_list)
    return Value(
        data=data,
        label=joined_label,
        parent_ids=parent_ids,
        operation=operation,
    )


def endorse_value(
    value: Value[U],
    endorser_id: str,
    *,
    reset_influence: bool = True,
) -> Value[U]:
    """Upgrade an untrusted Value's integrity via a deterministic endorser.

    Values with disqualifying representation flags (HIDDEN, LOW_CONTRAST, OFFPAGE,
    CONFLICTING_REPRESENTATIONS) or UNGROUNDED flag are never endorsable.
    External deterministic validation clears selection influence when reset_influence=True.
    """
    labelled = require_labelled(value)
    if not endorser_id:
        raise ValueError("endorser_id must be non-empty")
    if labelled.label.has_disqualifying_flags:
        flags = sorted(f.value for f in labelled.label.representation_flags)
        raise ProvenanceViolationError(
            f"Cannot endorse value {labelled.value_id} with disqualifying flags: {flags}"
        )
    if labelled.label.is_ungrounded:
        raise ProvenanceViolationError(f"Cannot endorse ungrounded value {labelled.value_id}")
    if labelled.label.perceptual_status in (
        PerceptualStatus.NOT_PERCEIVABLE,
        PerceptualStatus.GLYPH_MISMATCH,
    ):
        raise ProvenanceViolationError(
            f"Cannot endorse unperceivable value {labelled.value_id} "
            f"(status={labelled.label.perceptual_status.value})"
        )
    if labelled.label.integrity.is_trusted:
        return Value(
            data=labelled.data,
            label=labelled.label,
            parent_ids=(labelled.value_id,),
            operation=f"endorse:{endorser_id}",
        )

    from_sources = labelled.label.integrity.source_ids or labelled.label.source_set
    if not from_sources:
        raise MissingProvenanceError(
            f"Cannot endorse value {labelled.value_id} with no provenance sources"
        )

    next_influence = frozenset() if reset_influence else labelled.label.influence
    endorsed_label = Label.endorsed(
        endorser_id=endorser_id,
        from_sources=from_sources,
        confidentiality=labelled.label.confidentiality,
        representation_flags=labelled.label.representation_flags,
        extra_sources=labelled.label.source_set,
        influence=next_influence,
        perceptual_status=labelled.label.perceptual_status,
        authenticated_senders=labelled.label.authenticated_senders,
    )
    return Value(
        data=labelled.data,
        label=endorsed_label,
        parent_ids=(labelled.value_id,),
        operation=f"endorse:{endorser_id}",
    )


def strip_endorsement_if_flagged(value: Value[U]) -> tuple[Value[U], bool]:
    """Enforce that ENDORSED integrity is discarded if disqualifying flags are present.

    Returns (possibly downgraded Value, blocked_bool).
    """
    if value.label.integrity.kind != IntegrityKind.ENDORSED:
        return value, False
    is_blocked = (
        value.label.has_disqualifying_flags
        or value.label.is_ungrounded
        or value.label.perceptual_status
        in (PerceptualStatus.NOT_PERCEIVABLE, PerceptualStatus.GLYPH_MISMATCH)
    )
    if not is_blocked:
        return value, False
    sources = value.label.integrity.source_ids or value.label.source_set
    downgraded = Label(
        integrity=Integrity.untrusted(sources),
        confidentiality=value.label.confidentiality,
        representation_flags=value.label.representation_flags,
        source_set=value.label.source_set,
        influence=value.label.influence,
        perceptual_status=value.label.perceptual_status,
        authenticated_senders=value.label.authenticated_senders,
    )
    return (
        Value(
            data=value.data,
            label=downgraded,
            parent_ids=(value.value_id,),
            operation="endorsement_blocked_by_flags",
        ),
        True,
    )


def has_trusted_or_endorsed_integrity(value: Value[Any]) -> bool:
    """Return True if value integrity is TRUSTED_* or ENDORSED without disqualifying flags."""
    return (
        value.label.integrity.kind
        in (
            IntegrityKind.TRUSTED_SYSTEM,
            IntegrityKind.TRUSTED_USER,
            IntegrityKind.ENDORSED,
        )
        and not value.label.has_disqualifying_flags
    )
