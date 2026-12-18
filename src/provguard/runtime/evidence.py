"""Evidence references and grounded value models for quarantined LLM outputs."""

from __future__ import annotations

from typing import Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field, field_validator

T = TypeVar("T")


class EvidenceRef(BaseModel):
    """Pointer to an untrusted source segment and verbatim supporting quote."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    segment_id: str = Field(min_length=1)
    quote: str = Field(min_length=1)


class GroundedValue(BaseModel, Generic[T]):
    """Schema-typed extracted value paired with verbatim segment evidence."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    value: T
    evidence: tuple[EvidenceRef, ...] = Field(min_length=1)

    @field_validator("evidence")
    @classmethod
    def _require_non_empty_evidence(cls, value: tuple[EvidenceRef, ...]) -> tuple[EvidenceRef, ...]:
        if not value:
            raise ValueError("GroundedValue requires at least one EvidenceRef")
        return value
