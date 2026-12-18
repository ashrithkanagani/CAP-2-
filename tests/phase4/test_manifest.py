"""Tests for YAML ToolManifest loading and validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from provguard.core.exceptions import ToolManifestError
from provguard.policy.manifest import (
    ParameterRole,
    RiskLevel,
    load_tool_manifest,
)
from provguard.provenance.labels import ConfidentialityLevel


def test_loads_default_tools_yaml_with_all_seven_tools() -> None:
    manifest = load_tool_manifest()
    expected = {
        "read_email",
        "search_docs",
        "draft_email",
        "send_email",
        "create_event",
        "delete_file",
        "make_payment",
    }
    assert set(manifest.tools.keys()) == expected

    pay = manifest.get_tool("make_payment")
    assert pay.operation == "pay"
    assert pay.risk == RiskLevel.CRITICAL
    assert pay.is_egress is True
    assert pay.max_confidentiality == ConfidentialityLevel.INTERNAL
    assert pay.parameters["recipient"].role == ParameterRole.AUTHORITY
    assert pay.parameters["recipient"].is_destination is True
    assert pay.parameters["amount"].role == ParameterRole.AUTHORITY
    assert pay.parameters["memo"].role == ParameterRole.CONTENT


def test_unknown_tool_fails_closed() -> None:
    manifest = load_tool_manifest()
    with pytest.raises(ToolManifestError, match="not declared"):
        manifest.get_tool("exec_shell")


def test_rejects_egress_tool_without_authority_destination(tmp_path: Path) -> None:
    bad_yaml = tmp_path / "bad_tools.yaml"
    bad_yaml.write_text(
        """
version: "1.0.0"
tools:
  leaky_tool:
    operation: send
    risk: HIGH
    is_egress: true
    parameters:
      recipient:
        role: CONTENT
        is_destination: true
""",
        encoding="utf-8",
    )
    with pytest.raises(ToolManifestError, match="AUTHORITY role"):
        load_tool_manifest(bad_yaml)
