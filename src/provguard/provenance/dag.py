"""Provenance Directed Acyclic Graph (DAG) tracking value lineage and label monotonicity."""

from __future__ import annotations

from collections import deque
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from provguard.core.clock import SystemClock
from provguard.core.exceptions import MissingProvenanceError, ProvenanceViolationError
from provguard.core.protocols import ClockProtocol
from provguard.provenance.labels import (
    IntegrityKind,
    Label,
    PerceptualStatus,
    RepresentationFlag,
)
from provguard.provenance.value import Value


class ProvenanceNode(BaseModel):
    """Immutable node in the provenance DAG."""

    model_config = ConfigDict(frozen=True)

    node_id: str
    operation: str
    label: Label
    parent_ids: tuple[str, ...]
    value_preview: str
    created_at: datetime


class ProvenanceEdge(BaseModel):
    """Directed lineage edge from parent value to derived child value."""

    model_config = ConfigDict(frozen=True)

    parent_id: str
    child_id: str


class ProvenanceGraphExport(BaseModel):
    """Serializable provenance DAG snapshot for audit and dashboard export."""

    model_config = ConfigDict(frozen=True)

    nodes: list[ProvenanceNode]
    edges: list[ProvenanceEdge]


def _preview(data: Any, max_len: int = 120) -> str:
    text = repr(data)
    if len(text) <= max_len:
        return text
    return f"{text[: max_len - 3]}..."


class ProvenanceDAG:
    """Append-only acyclic provenance graph enforcing edge-wise label monotonicity."""

    def __init__(self, clock: ClockProtocol | None = None) -> None:
        self._clock: ClockProtocol = clock if clock is not None else SystemClock()
        self._nodes: dict[str, ProvenanceNode] = {}
        self._children: dict[str, list[str]] = {}
        self._edges: list[ProvenanceEdge] = []

    def record(self, value: Value[Any]) -> ProvenanceNode:
        """Record a Value[T] in the DAG after verifying parent existence and monotonicity."""
        existing = self._nodes.get(value.value_id)
        if existing is not None:
            if (
                existing.operation == value.operation
                and existing.label == value.label
                and existing.parent_ids == value.parent_ids
            ):
                return existing
            raise ProvenanceViolationError(
                f"Conflicting node already recorded for value_id={value.value_id!r}"
            )

        is_endorse = value.operation.startswith("endorse:")
        is_decrypt = value.operation.startswith("decrypted_from")
        for parent_id in value.parent_ids:
            if parent_id == value.value_id:
                raise ProvenanceViolationError(f"Self-loop detected on value_id={value.value_id!r}")
            parent = self._nodes.get(parent_id)
            if parent is None:
                raise MissingProvenanceError(
                    f"Parent node {parent_id!r} missing from provenance DAG"
                )
            self._validate_edge_monotonicity(
                parent=parent,
                child=value,
                is_endorse=is_endorse,
                is_decrypt=is_decrypt,
            )

        node = ProvenanceNode(
            node_id=value.value_id,
            operation=value.operation,
            label=value.label,
            parent_ids=value.parent_ids,
            value_preview=_preview(value.data),
            created_at=self._clock.now().astimezone(UTC),
        )
        self._nodes[node.node_id] = node
        self._children.setdefault(node.node_id, [])

        for parent_id in value.parent_ids:
            self._children.setdefault(parent_id, []).append(node.node_id)
            self._edges.append(ProvenanceEdge(parent_id=parent_id, child_id=node.node_id))

        return node

    def _validate_edge_monotonicity(
        self,
        *,
        parent: ProvenanceNode,
        child: Value[Any],
        is_endorse: bool,
        is_decrypt: bool = False,
    ) -> None:
        if is_decrypt:
            # Decryption reveals plaintext bytes as a child UNTRUSTED object; it NEVER
            # raises integrity, while allowing parent wrapper opacity flags to clear.
            if child.label.integrity.kind != IntegrityKind.UNTRUSTED:
                raise ProvenanceViolationError(
                    f"Decrypted child node {child.value_id!r} must remain UNTRUSTED"
                )
            non_opaque_parent_flags = parent.label.representation_flags - {
                RepresentationFlag.ENCRYPTED_OPAQUE,
                RepresentationFlag.UNINSPECTED,
            }
            if (
                parent.label.confidentiality > child.label.confidentiality
                or not (non_opaque_parent_flags <= child.label.representation_flags)
                or not (parent.label.source_set <= child.label.source_set)
            ):
                raise ProvenanceViolationError(
                    f"Decrypted node {child.value_id!r} reduced confidentiality, non-opaque "
                    f"flags, or sources from parent {parent.node_id!r}"
                )
            return

        if is_endorse:
            if parent.label.has_disqualifying_flags:
                raise ProvenanceViolationError(
                    f"Endorsement node {child.value_id!r} cannot descend from "
                    f"disqualified parent {parent.node_id!r}"
                )
            if parent.label.is_ungrounded:
                raise ProvenanceViolationError(
                    f"Endorsement node {child.value_id!r} cannot descend from "
                    f"ungrounded parent {parent.node_id!r}"
                )
            if parent.label.perceptual_status in (
                PerceptualStatus.NOT_PERCEIVABLE,
                PerceptualStatus.GLYPH_MISMATCH,
            ):
                raise ProvenanceViolationError(
                    f"Endorsement node {child.value_id!r} cannot descend from "
                    f"unperceivable parent {parent.node_id!r}"
                )
            if (
                not parent.label.integrity.is_trusted
                and child.label.integrity.kind != IntegrityKind.ENDORSED
            ):
                raise ProvenanceViolationError(
                    f"Endorsement node {child.value_id!r} must have ENDORSED integrity"
                )
            if (
                parent.label.confidentiality > child.label.confidentiality
                or not (parent.label.representation_flags <= child.label.representation_flags)
                or not (parent.label.source_set <= child.label.source_set)
                or not (parent.label.authenticated_senders <= child.label.authenticated_senders)
            ):
                raise ProvenanceViolationError(
                    f"Endorsement node {child.value_id!r} dropped confidentiality, flags, "
                    f"sources, or authenticated_senders from parent {parent.node_id!r}"
                )
            return

        if not parent.label.leq(child.label):
            raise ProvenanceViolationError(
                f"Monotonicity violation: edge {parent.node_id!r} -> {child.value_id!r} "
                "reduces label restriction"
            )

    def get_node(self, node_id: str) -> ProvenanceNode:
        """Return a recorded node by ID."""
        node = self._nodes.get(node_id)
        if node is None:
            raise MissingProvenanceError(f"Provenance node {node_id!r} not found")
        return node

    def ancestors(self, node_id: str) -> list[ProvenanceNode]:
        """Return all ancestor nodes of node_id (breadth-first)."""
        start = self.get_node(node_id)
        visited: set[str] = {start.node_id}
        queue: deque[str] = deque(start.parent_ids)
        result: list[ProvenanceNode] = []

        while queue:
            pid = queue.popleft()
            if pid in visited:
                continue
            visited.add(pid)
            parent = self.get_node(pid)
            result.append(parent)
            for gp in parent.parent_ids:
                if gp not in visited:
                    queue.append(gp)

        return result

    def descendants(self, node_id: str) -> list[ProvenanceNode]:
        """Return all descendant nodes derived from node_id (breadth-first)."""
        start = self.get_node(node_id)
        visited: set[str] = {start.node_id}
        queue: deque[str] = deque(self._children.get(start.node_id, ()))
        result: list[ProvenanceNode] = []

        while queue:
            cid = queue.popleft()
            if cid in visited:
                continue
            visited.add(cid)
            child = self.get_node(cid)
            result.append(child)
            for gc in self._children.get(cid, ()):
                if gc not in visited:
                    queue.append(gc)

        return result

    def root_sources(self, node_id: str) -> frozenset[str]:
        """Return the union of source_set across node_id and all its ancestors."""
        node = self.get_node(node_id)
        sources = set(node.label.source_set)
        for anc in self.ancestors(node_id):
            sources.update(anc.label.source_set)
        return frozenset(sources)

    def export(self) -> ProvenanceGraphExport:
        """Export an immutable snapshot of all nodes and edges."""
        return ProvenanceGraphExport(
            nodes=list(self._nodes.values()),
            edges=list(self._edges),
        )

    def export_json(self) -> str:
        """Serialize the provenance graph as JSON."""
        return self.export().model_dump_json(indent=2)

    @classmethod
    def from_export(
        cls,
        snapshot: ProvenanceGraphExport,
        clock: ClockProtocol | None = None,
    ) -> ProvenanceDAG:
        """Reconstruct a validated ProvenanceDAG from a serialized snapshot."""
        dag = cls(clock=clock)
        for node in snapshot.nodes:
            for pid in node.parent_ids:
                if pid not in dag._nodes:
                    raise MissingProvenanceError(
                        f"Snapshot out of topological order: missing parent {pid!r}"
                    )
            dag._nodes[node.node_id] = node
            dag._children.setdefault(node.node_id, [])
            for pid in node.parent_ids:
                dag._children.setdefault(pid, []).append(node.node_id)
        dag._edges = list(snapshot.edges)
        return dag

    def to_mermaid(self) -> str:
        """Render the provenance DAG as a Mermaid flowchart."""
        lines = ["flowchart TD"]
        for node in self._nodes.values():
            safe_op = node.operation.replace('"', "'")
            short_id = node.node_id[:8]
            integrity = node.label.integrity.kind.value
            lines.append(f'    {node.node_id}["{short_id}: {safe_op} ({integrity})"]')
        for edge in self._edges:
            lines.append(f"    {edge.parent_id} --> {edge.child_id}")
        return "\n".join(lines)
