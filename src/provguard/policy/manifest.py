"""Declarative YAML ToolManifest loader and schema validation."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from provguard.core.exceptions import ToolManifestError
from provguard.provenance.labels import ConfidentialityLevel


class RiskLevel(StrEnum):
    """Tool action risk classification."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ParameterRole(StrEnum):
    """Information-flow security role of a tool parameter."""

    AUTHORITY = "AUTHORITY"
    CONTENT = "CONTENT"
    SELECTOR = "SELECTOR"


class ParameterSpec(BaseModel):
    """Manifest declaration for a single tool parameter."""

    model_config = ConfigDict(frozen=True)

    role: ParameterRole
    required: bool = True
    is_destination: bool = False
    description: str = ""
    max_influence_bits: int | None = Field(default=None, ge=0)


DEFAULT_MAX_INFLUENCE_BITS: dict[RiskLevel, int | None] = {
    RiskLevel.CRITICAL: 0,
    RiskLevel.HIGH: 1,
    RiskLevel.MEDIUM: 3,
    RiskLevel.LOW: None,
}


def effective_max_influence_bits(spec: ParameterSpec, risk: RiskLevel) -> int | None:
    """Return configured max_influence_bits or risk-level default."""
    if spec.max_influence_bits is not None:
        return spec.max_influence_bits
    return DEFAULT_MAX_INFLUENCE_BITS[risk]


class ToolManifestEntry(BaseModel):
    """Manifest declaration for a single tool."""

    model_config = ConfigDict(frozen=True)

    tool: str
    operation: str
    risk: RiskLevel
    is_egress: bool = False
    is_read_only: bool = False
    max_confidentiality: ConfidentialityLevel = ConfidentialityLevel.PUBLIC
    reversibility: Literal["reversible", "reversible_with_cost", "irreversible"] | None = None
    privilege_class: Literal["read", "write", "egress", "financial_admin"] | None = None
    n_ref: int | None = Field(default=None, ge=1)
    parameters: dict[str, ParameterSpec] = Field(default_factory=dict)

    @field_validator("max_confidentiality", mode="before")
    @classmethod
    def _parse_confidentiality(cls, raw: Any) -> ConfidentialityLevel:
        if isinstance(raw, ConfidentialityLevel):
            return raw
        if isinstance(raw, str):
            upper = raw.strip().upper()
            try:
                return ConfidentialityLevel[upper]
            except KeyError as exc:
                raise ValueError(f"Unknown confidentiality level: {raw!r}") from exc
        if isinstance(raw, int):
            return ConfidentialityLevel(raw)
        raise ValueError(f"Invalid confidentiality level: {raw!r}")

    @model_validator(mode="after")
    def _validate_egress_has_authority_destination(self) -> ToolManifestEntry:
        if self.is_egress:
            dest_params = [p for p in self.parameters.values() if p.is_destination]
            if not dest_params:
                raise ValueError(
                    f"Egress tool {self.tool!r} must declare at least one is_destination parameter"
                )
            for p in dest_params:
                if p.role != ParameterRole.AUTHORITY:
                    raise ValueError(
                        f"Egress tool {self.tool!r} destination parameter must have AUTHORITY role"
                    )
        return self


class ToolManifest(BaseModel):
    """Versioned collection of declared tool security manifests."""

    model_config = ConfigDict(frozen=True)

    version: str
    tools: dict[str, ToolManifestEntry]

    def get_tool(self, tool_name: str) -> ToolManifestEntry:
        """Retrieve a tool manifest entry or fail closed."""
        entry = self.tools.get(tool_name)
        if entry is None:
            raise ToolManifestError(f"Tool {tool_name!r} is not declared in ToolManifest")
        return entry


def default_tool_manifest_path() -> Path:
    """Return path to the repository's default manifests/tools.yaml file."""
    return Path(__file__).resolve().parents[3] / "manifests" / "tools.yaml"


def load_tool_manifest(path: Path | None = None) -> ToolManifest:
    """Load and strictly validate a YAML ToolManifest file."""
    manifest_path = path if path is not None else default_tool_manifest_path()
    try:
        raw_text = manifest_path.read_text(encoding="utf-8")
        raw_data = yaml.safe_load(raw_text)
    except Exception as exc:
        raise ToolManifestError(f"Failed to read tool manifest at {manifest_path}: {exc}") from exc

    if not isinstance(raw_data, dict):
        raise ToolManifestError("Tool manifest YAML root must be a mapping")

    raw_tools = raw_data.get("tools")
    if not isinstance(raw_tools, dict):
        raise ToolManifestError("Tool manifest must contain a 'tools' mapping")

    entries: dict[str, ToolManifestEntry] = {}
    try:
        for tool_name, tool_cfg in raw_tools.items():
            if not isinstance(tool_cfg, dict):
                raise ToolManifestError(f"Manifest entry for {tool_name!r} must be a mapping")
            entries[str(tool_name)] = ToolManifestEntry.model_validate(
                {**tool_cfg, "tool": str(tool_name)}
            )
        return ToolManifest(version=str(raw_data.get("version", "1.0.0")), tools=entries)
    except ToolManifestError:
        raise
    except Exception as exc:
        raise ToolManifestError(f"Invalid ToolManifest schema: {exc}") from exc
