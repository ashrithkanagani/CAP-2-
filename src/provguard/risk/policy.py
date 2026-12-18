"""Versioned, SHA-256 verified SGCRS risk_policy.yaml schema and loader."""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from provguard.core.exceptions import RiskPolicyError
from provguard.risk.features.provenance import DEFAULT_FLAG_WEIGHTS

DEFAULT_RISK_POLICY_PATH = Path(__file__).resolve().parents[3] / "risk_policy.yaml"


class RiskWeights(BaseModel):
    """Non-negative group weights and bias for monotone logistic risk scoring."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    A: float = Field(ge=0.0, default=1.2)
    I: float = Field(ge=0.0, default=1.8)  # noqa: E741
    X: float = Field(ge=0.0, default=1.0)
    C: float = Field(ge=0.0, default=0.8)
    bias: float = Field(default=-2.2)


class RiskThresholds(BaseModel):
    """Ordered tier boundaries 0 <= tau1 <= tau2 <= tau3 <= 1."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tau1: float = Field(ge=0.0, le=1.0, default=0.25)
    tau2: float = Field(ge=0.0, le=1.0, default=0.55)
    tau3: float = Field(ge=0.0, le=1.0, default=0.80)

    @model_validator(mode="after")
    def _check_ordered(self) -> RiskThresholds:
        if not (self.tau1 <= self.tau2 <= self.tau3):
            raise ValueError(
                f"Thresholds must satisfy tau1 <= tau2 <= tau3, got "
                f"({self.tau1}, {self.tau2}, {self.tau3})"
            )
        return self


class RiskPolicyConfig(BaseModel):
    """Validated schema for risk_policy.yaml."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    version: int = Field(ge=1, default=1)
    weights: RiskWeights = Field(default_factory=RiskWeights)
    pooling_lambda: float = Field(ge=0.0, le=1.0, default=0.5)
    factor_params: dict[str, Any] = Field(
        default_factory=lambda: {
            "N_ref": 10,
            "amount_ref": {"USD": 10000.0, "INR": 100000.0, "EUR": 10000.0, "GBP": 10000.0},
            "data_volume_ref": 10000.0,
            "H_ref": 4,
            "K": 4,
            "K_formats": 3,
        }
    )
    flag_weights: dict[str, float] = Field(default_factory=lambda: dict(DEFAULT_FLAG_WEIGHTS))
    thresholds: RiskThresholds = Field(default_factory=RiskThresholds)
    hard_floors: tuple[str, ...] = (
        "CONFLICT_FLAG_ON_AUTHORITY",
        "UNINSPECTED_ON_AUTHORITY",
        "TAINTED_EGRESS_DEST",
        "UNPERCEIVABLE_ON_AUTHORITY",
        "UNGROUNDED_ON_AUTHORITY",
        "CONFIDENTIALITY_ABOVE_CLEARANCE",
        "UNKNOWN_TOOL_OR_MISSING_PROVENANCE",
    )

    @field_validator("flag_weights", mode="before")
    @classmethod
    def _normalize_flag_weights(cls, raw: Any) -> dict[str, float]:
        if raw is None:
            return dict(DEFAULT_FLAG_WEIGHTS)
        if not isinstance(raw, dict):
            raise ValueError("flag_weights must be a mapping")
        out: dict[str, float] = {}
        for k, v in raw.items():
            val = float(v)
            if val < 0.0:
                raise ValueError(f"flag_weight for {k!r} must be non-negative, got {val}")
            out[str(k).strip().lower()] = val
        return out


class LoadedRiskPolicy(BaseModel):
    """Loaded risk policy paired with its verified SHA-256 digest."""

    model_config = ConfigDict(frozen=True)

    config: RiskPolicyConfig
    sha256: str
    path: Path | None = None


def default_uncalibrated_policy() -> LoadedRiskPolicy:
    """Return deterministic uniform-baseline RiskPolicyConfig for Phase 1 / G6 ablation."""
    cfg = RiskPolicyConfig(
        version=1,
        weights=RiskWeights(A=1.0, I=1.0, X=1.0, C=1.0, bias=-2.0),
        pooling_lambda=0.5,
        thresholds=RiskThresholds(tau1=0.25, tau2=0.55, tau3=0.80),
    )
    canonical = yaml.safe_dump(cfg.model_dump(mode="json"), sort_keys=True).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    return LoadedRiskPolicy(config=cfg, sha256=digest, path=None)


def compute_policy_sha256(path: Path) -> str:
    """Compute SHA-256 hex digest of a risk_policy.yaml file's exact bytes."""
    if not path.exists():
        raise RiskPolicyError(f"Risk policy file not found: {path}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_signed_risk_policy(
    config: RiskPolicyConfig,
    policy_path: Path = DEFAULT_RISK_POLICY_PATH,
    *,
    hash_path: Path | None = None,
) -> LoadedRiskPolicy:
    """Serialize RiskPolicyConfig to YAML and write companion .sha256 signature file."""
    sig_path = hash_path if hash_path is not None else Path(f"{policy_path}.sha256")
    payload = config.model_dump(mode="json")
    payload["hard_floors"] = list(config.hard_floors)
    text = yaml.safe_dump(payload, sort_keys=False)
    policy_path.parent.mkdir(parents=True, exist_ok=True)
    policy_path.write_bytes(text.encode("utf-8"))
    digest = hashlib.sha256(policy_path.read_bytes()).hexdigest()
    sig_path.write_bytes(f"{digest}  {policy_path.name}\n".encode())
    return LoadedRiskPolicy(config=config, sha256=digest, path=policy_path)


def load_risk_policy(
    policy_path: Path = DEFAULT_RISK_POLICY_PATH,
    *,
    hash_path: Path | None = None,
    strict: bool = True,
) -> LoadedRiskPolicy:
    """Load and validate risk_policy.yaml, verifying .sha256 signature in strict mode."""
    if not policy_path.exists():
        raise RiskPolicyError(f"Missing risk policy file: {policy_path}")

    raw_bytes = policy_path.read_bytes()
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    sig_path = hash_path if hash_path is not None else Path(f"{policy_path}.sha256")

    if strict:
        if not sig_path.exists():
            raise RiskPolicyError(
                f"Unsigned risk policy rejected in strict mode (missing {sig_path})"
            )
        raw_sig = sig_path.read_text(encoding="utf-8").strip()
        if not raw_sig:
            raise RiskPolicyError(f"Empty risk policy signature file: {sig_path}")
        expected_sha = raw_sig.split()[0].strip().lower()
        if len(expected_sha) != 64 or any(c not in "0123456789abcdef" for c in expected_sha):
            raise RiskPolicyError(f"Malformed SHA-256 in {sig_path}: {expected_sha!r}")
        if not hmac.compare_digest(actual_sha, expected_sha):
            raise RiskPolicyError(
                f"Risk policy hash mismatch for {policy_path}: "
                f"expected={expected_sha}, actual={actual_sha}"
            )

    try:
        parsed = yaml.safe_load(raw_bytes.decode("utf-8"))
        config = RiskPolicyConfig.model_validate(parsed)
    except Exception as exc:
        raise RiskPolicyError(f"Invalid risk policy schema in {policy_path}: {exc}") from exc

    return LoadedRiskPolicy(config=config, sha256=actual_sha, path=policy_path)
