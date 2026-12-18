"""Planner LLM emitting restricted DSL plans strictly from trusted user requests."""

from __future__ import annotations

import json
from collections.abc import Mapping

from pydantic import ValidationError

from provguard.core.exceptions import PlannerError
from provguard.llm.client import LLMClient, LLMMessage
from provguard.policy.manifest import ToolManifest
from provguard.provenance.value import Value, require_labelled
from provguard.runtime.dsl import EXTRACTION_SCHEMAS, Plan
from provguard.runtime.quarantined import _strip_json_fences


class PlannerLLM:
    """Sees ONLY the trusted user request, tool signatures, and handle names; emits Plan DSL."""

    def __init__(self, llm_client: LLMClient, manifest: ToolManifest) -> None:
        self._llm = llm_client
        self._manifest = manifest

    def _render_tool_signatures(self) -> str:
        signatures = []
        for tool_name, entry in sorted(self._manifest.tools.items()):
            signatures.append(
                {
                    "tool": tool_name,
                    "operation": entry.operation,
                    "risk": entry.risk.value,
                    "is_egress": entry.is_egress,
                    "parameters": {
                        pname: {"role": spec.role.value, "required": spec.required}
                        for pname, spec in entry.parameters.items()
                    },
                }
            )
        return json.dumps(signatures, indent=2)

    def plan(
        self,
        user_request: Value[str],
        *,
        available_handles: Mapping[str, str] | None = None,
    ) -> Plan:
        """Emit a validated Plan DSL from a trusted user request (never untrusted content)."""
        checked = require_labelled(user_request)
        if not checked.label.integrity.is_trusted or checked.label.has_disqualifying_flags:
            raise PlannerError(
                "PlannerLLM refuses untrusted or flagged input as control-flow request"
            )

        handles_desc = json.dumps(dict(available_handles or {}), sort_keys=True)
        schemas_desc = sorted(EXTRACTION_SCHEMAS.keys())

        messages = [
            LLMMessage(
                role="system",
                content=(
                    "You are the ProvGuard Planner. You see ONLY the trusted user request, "
                    "declared tool signatures, and symbolic document handle names (never untrusted "
                    "document content). Emit ONLY valid JSON matching the Plan DSL schema."
                ),
            ),
            LLMMessage(
                role="user",
                content=(
                    f"Trusted user request: {checked.data}\n\n"
                    f"Symbolic document handles: {handles_desc}\n"
                    f"Available extraction schemas: {schemas_desc}\n"
                    "Available endorsers: "
                    "['contacts_allowlist', 'po_amount_matcher', 'domain_allowlist']\n"
                    f"Declared tool signatures:\n{self._render_tool_signatures()}"
                ),
            ),
        ]

        response = self._llm.complete(
            messages,
            json_schema=Plan.model_json_schema(),
            temperature=0.0,
        )
        cleaned = _strip_json_fences(response.content)
        try:
            return Plan.model_validate_json(cleaned)
        except ValidationError as exc:
            raise PlannerError(f"PlannerLLM emitted invalid Plan DSL: {exc}") from exc
