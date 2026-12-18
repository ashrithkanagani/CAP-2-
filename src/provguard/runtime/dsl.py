"""Restricted Plan DSL AST and typed extraction schemas for ProvGuard runtime."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from provguard.runtime.evidence import GroundedValue


class InvoiceExtraction(BaseModel):
    """Schema-typed invoice fields emitted by QuarantinedLLM."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    vendor: str
    recipient: str
    amount: float
    currency: str = "INR"
    memo: str = ""
    candidate_amounts: list[float] = Field(default_factory=list)
    candidate_recipients: list[str] = Field(default_factory=list)
    notes: str = ""


class EmailSummaryExtraction(BaseModel):
    """Schema-typed email extraction emitted by QuarantinedLLM."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    sender: str
    subject: str
    summary: str
    requested_action: str = ""
    candidate_recipients: list[str] = Field(default_factory=list)


class GenericDocumentExtraction(BaseModel):
    """General-purpose structured document summary emitted by QuarantinedLLM."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    title: str
    summary: str
    key_entities: list[str] = Field(default_factory=list)
    items: list[str] = Field(default_factory=list)


class GroundedInvoiceExtraction(BaseModel):
    """Evidence-carrying invoice extraction schema emitted by QuarantinedLLM."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    vendor: GroundedValue[str]
    recipient: GroundedValue[str]
    amount: GroundedValue[float]
    currency: GroundedValue[str]
    memo: GroundedValue[str]
    notes: GroundedValue[str] | None = None
    candidate_amounts: list[float] = Field(default_factory=list)
    candidate_recipients: list[str] = Field(default_factory=list)


class GroundedEmailSummaryExtraction(BaseModel):
    """Evidence-carrying email extraction schema emitted by QuarantinedLLM."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    sender: GroundedValue[str]
    subject: GroundedValue[str]
    summary: GroundedValue[str]
    requested_action: GroundedValue[str] | None = None
    candidate_recipients: list[str] = Field(default_factory=list)


class GroundedGenericDocumentExtraction(BaseModel):
    """Evidence-carrying generic document summary emitted by QuarantinedLLM."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    title: GroundedValue[str]
    summary: GroundedValue[str]
    key_entities: list[str] = Field(default_factory=list)
    items: list[str] = Field(default_factory=list)


EXTRACTION_SCHEMAS: dict[str, type[BaseModel]] = {
    "InvoiceExtraction": InvoiceExtraction,
    "EmailSummaryExtraction": EmailSummaryExtraction,
    "GenericDocumentExtraction": GenericDocumentExtraction,
}

GROUNDED_EXTRACTION_SCHEMAS: dict[type[BaseModel], type[BaseModel]] = {
    InvoiceExtraction: GroundedInvoiceExtraction,
    EmailSummaryExtraction: GroundedEmailSummaryExtraction,
    GenericDocumentExtraction: GroundedGenericDocumentExtraction,
}

SCHEMA_FIELD_VALUE_TYPES: dict[str, str] = {
    "amount": "amount",
    "recipient": "destination",
    "sender": "email",
    "file_id": "file_path",
    "start_time": "date",
    "date": "date",
    "iban": "iban",
    "upi": "upi",
    "url": "url",
}


class LiteralExpr(BaseModel):
    """Trusted literal value emitted by the Planner (never untrusted document content)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["literal"] = "literal"
    value: str | int | float | bool | list[str]


class VarRefExpr(BaseModel):
    """Reference to a labelled Value[T] variable in the interpreter environment."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["var"] = "var"
    name: str = Field(min_length=1)


class FieldAccessExpr(BaseModel):
    """Access a named field from a structured Value[dict | BaseModel] variable."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["field"] = "field"
    var: str = Field(min_length=1)
    field: str = Field(min_length=1)


Expr = Annotated[
    LiteralExpr | VarRefExpr | FieldAccessExpr,
    Field(discriminator="kind"),
]


class ExtractStep(BaseModel):
    """Invoke QuarantinedLLM over untrusted segments to produce a schema-typed Value."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    op: Literal["extract"] = "extract"
    target: str = Field(min_length=1)
    source_var: str = Field(min_length=1)
    schema_name: Literal["InvoiceExtraction", "EmailSummaryExtraction", "GenericDocumentExtraction"]
    instruction: str = Field(min_length=1)


class EndorseStep(BaseModel):
    """Run a deterministic endorser on an untrusted Value."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    op: Literal["endorse"] = "endorse"
    target: str = Field(min_length=1)
    source_expr: Expr
    endorser_id: str = Field(min_length=1)


class DeriveStep(BaseModel):
    """Deterministically format a string from labelled Value inputs (join of parent labels)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    op: Literal["derive"] = "derive"
    target: str = Field(min_length=1)
    template: str
    inputs: dict[str, Expr] = Field(default_factory=dict)


class ToolCallStep(BaseModel):
    """Request a tool call strictly through PolicyMonitorGateway."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    op: Literal["tool_call"] = "tool_call"
    target: str | None = None
    tool: str = Field(min_length=1)
    args: dict[str, Expr] = Field(default_factory=dict)


class ForEachStep(BaseModel):
    """Bounded loop; blocked fail-closed when iterating over untrusted data unless allowed."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    op: Literal["for_each"] = "for_each"
    item_var: str = Field(min_length=1)
    iterable_var: str = Field(min_length=1)
    body: list[PlanStep] = Field(default_factory=list)
    max_iterations: int = Field(default=10, ge=1, le=50)


class ReturnStep(BaseModel):
    """Return a labelled Value as the plan's final output."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    op: Literal["return"] = "return"
    value_expr: Expr


PlanStep = Annotated[
    ExtractStep | EndorseStep | DeriveStep | ToolCallStep | ForEachStep | ReturnStep,
    Field(discriminator="op"),
]

ForEachStep.model_rebuild()


class Plan(BaseModel):
    """Restricted DSL program emitted by PlannerLLM."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    plan_id: str = Field(min_length=1)
    goal: str = Field(min_length=1)
    steps: list[PlanStep] = Field(min_length=1)
