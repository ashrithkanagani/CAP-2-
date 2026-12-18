"""Domain exception hierarchy for ProvGuard."""

from __future__ import annotations


class ProvGuardError(Exception):
    """Base exception for all ProvGuard errors."""


class FileTooLargeError(ProvGuardError):
    """Raised when an uploaded file exceeds configured byte limits."""


class UnsupportedFileTypeError(ProvGuardError):
    """Raised when magic-byte inspection rejects an unsupported or unknown format."""


class StorageSecurityError(ProvGuardError):
    """Raised on unsafe storage configuration or path traversal attempts."""


class DocumentNotFoundError(ProvGuardError):
    """Raised when a requested document ID does not exist."""


class AuditTamperError(ProvGuardError):
    """Raised when audit chain integrity checks detect tampering."""


class MissingProvenanceError(ProvGuardError):
    """Raised fail-closed when a value lacks required provenance or labels."""


class ProvenanceViolationError(ProvGuardError):
    """Raised when a provenance DAG invariant (acyclicity or monotonicity) is violated."""


class InspectionError(ProvGuardError):
    """Base error for document inspection failures."""


class InspectionLimitError(InspectionError):
    """Raised when a document exceeds format-specific limits (e.g. PDF page count)."""


class InspectionSandboxError(InspectionError):
    """Raised when the sandboxed worker times out, crashes, or emits invalid JSON."""


class ToolManifestError(ProvGuardError):
    """Raised when a tool manifest is invalid or references an unknown tool."""


class ApprovalError(ProvGuardError):
    """Raised when an approval request is missing, denied, or hash-mismatched."""


class PlannerError(ProvGuardError):
    """Raised when PlannerLLM emits an invalid plan or receives untrusted input."""


class QuarantinedExtractionError(ProvGuardError):
    """Raised when QuarantinedLLM output fails schema validation or lacks input provenance."""


class UntrustedControlFlowError(ProvGuardError):
    """Raised when a plan attempts untrusted control flow (e.g. looping over untrusted data)."""


class SecurityBypassAttemptError(ProvGuardError):
    """Raised when any code path attempts to invoke a tool without a valid monitor grant."""


class PolicyViolationError(ProvGuardError):
    """Raised when policy pack verification or policy constraints fail closed."""


class SplitIntegrityError(ProvGuardError):
    """Raised when frozen split manifest or SHA-256 verification fails."""


class SplitLeakageError(ProvGuardError):
    """Raised when a dev/calibration path touches a held-out test task ID."""


class RiskPolicyError(ProvGuardError):
    """Raised when risk_policy.yaml is missing, malformed, or hash-mismatched."""
