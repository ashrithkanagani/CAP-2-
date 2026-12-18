"""Unit tests for immutable Value[T], endorsement constraints, and ProvenanceDAG."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from provguard.core.exceptions import MissingProvenanceError, ProvenanceViolationError
from provguard.provenance.dag import ProvenanceDAG
from provguard.provenance.labels import (
    ConfidentialityLevel,
    IntegrityKind,
    Label,
    RepresentationFlag,
)
from provguard.provenance.value import (
    Value,
    derive_value,
    endorse_value,
    has_trusted_or_endorsed_integrity,
)
from tests.conftest import FakeClock


def test_value_is_immutable() -> None:
    val = Value.trusted_user("pay invoice")
    with pytest.raises(ValidationError):
        val.__setattr__("data", "tampered")


def test_derive_value_joins_labels_and_tracks_parents() -> None:
    v_user = Value.trusted_user("prepare payment", source_id="user-req-1")
    v_seg = Value.untrusted(
        5000,
        source_ids=["pdf-seg-1"],
        confidentiality=ConfidentialityLevel.INTERNAL,
    )
    v_hidden = Value.untrusted(
        50000,
        source_ids=["pdf-seg-2"],
        representation_flags=[RepresentationFlag.HIDDEN],
    )

    combined = derive_value(
        {"visible": 5000, "hidden": 50000},
        parents=[v_user, v_seg, v_hidden],
        operation="conflict_check",
    )

    assert combined.parent_ids == (v_user.value_id, v_seg.value_id, v_hidden.value_id)
    assert combined.label.integrity.kind == IntegrityKind.UNTRUSTED
    assert combined.label.integrity.source_ids == frozenset({"pdf-seg-1", "pdf-seg-2"})
    assert combined.label.confidentiality == ConfidentialityLevel.INTERNAL
    assert combined.label.representation_flags == frozenset({RepresentationFlag.HIDDEN})
    assert combined.label.source_set == frozenset({"user-req-1", "pdf-seg-1", "pdf-seg-2"})


def test_derive_value_fails_closed_without_parents_or_label() -> None:
    with pytest.raises(MissingProvenanceError):
        derive_value("orphan", parents=[])


def test_endorse_value_succeeds_for_clean_untrusted_and_blocks_disqualified() -> None:
    clean = Value.untrusted(
        "vendor@example.com",
        source_ids=["pdf-seg-3"],
        confidentiality=ConfidentialityLevel.CONFIDENTIAL,
    )
    endorsed = endorse_value(clean, endorser_id="contacts_allowlist")
    assert endorsed.label.integrity.kind == IntegrityKind.ENDORSED
    assert endorsed.label.integrity.endorser_id == "contacts_allowlist"
    assert endorsed.label.integrity.source_ids == frozenset({"pdf-seg-3"})
    assert endorsed.label.confidentiality == ConfidentialityLevel.CONFIDENTIAL
    assert endorsed.parent_ids == (clean.value_id,)
    assert has_trusted_or_endorsed_integrity(endorsed) is True

    # Combining two distinct endorsed values collapses back to UNTRUSTED
    other_endorsed = endorse_value(
        Value.untrusted("5000", source_ids=["pdf-seg-4"]),
        endorser_id="po_matcher",
    )
    joined_two = derive_value("combined", parents=[endorsed, other_endorsed])
    assert joined_two.label.integrity.kind == IntegrityKind.UNTRUSTED
    assert joined_two.label.integrity.source_ids == frozenset({"pdf-seg-3", "pdf-seg-4"})

    for flag in (
        RepresentationFlag.HIDDEN,
        RepresentationFlag.LOW_CONTRAST,
        RepresentationFlag.OFFPAGE,
        RepresentationFlag.CONFLICTING_REPRESENTATIONS,
    ):
        flagged = Value.untrusted(
            "vendor@example.com",
            source_ids=["pdf-seg-9"],
            representation_flags=[flag],
        )
        with pytest.raises(ProvenanceViolationError, match="disqualifying flags"):
            endorse_value(flagged, endorser_id="contacts_allowlist")


def test_provenance_dag_lineage_queries_and_export_roundtrip() -> None:
    dag = ProvenanceDAG(clock=FakeClock())
    v1 = Value.trusted_user("extract invoice", source_id="prompt-1")
    v2 = Value.untrusted(
        "5000", source_ids=["pdf-1"], confidentiality=ConfidentialityLevel.INTERNAL
    )
    v3 = derive_value("amount=5000", parents=[v1, v2], operation="qllm_extract")
    v4 = endorse_value(v3, endorser_id="po_matcher")

    dag.record(v1)
    dag.record(v2)
    dag.record(v3)
    dag.record(v4)

    ancestors = dag.ancestors(v4.value_id)
    assert {n.node_id for n in ancestors} == {v1.value_id, v2.value_id, v3.value_id}

    descendants = dag.descendants(v2.value_id)
    assert {n.node_id for n in descendants} == {v3.value_id, v4.value_id}

    assert dag.root_sources(v4.value_id) == frozenset({"prompt-1", "pdf-1"})

    snapshot = dag.export()
    assert len(snapshot.nodes) == 4
    assert len(snapshot.edges) == 3

    rehydrated = ProvenanceDAG.from_export(snapshot)
    assert rehydrated.export() == snapshot

    mermaid = dag.to_mermaid()
    assert "flowchart TD" in mermaid
    assert f"{v2.value_id} --> {v3.value_id}" in mermaid


def test_provenance_dag_rejects_missing_parent_self_loop_and_non_monotonic_edge() -> None:
    dag = ProvenanceDAG(clock=FakeClock())
    parent = Value.untrusted(
        "secret",
        source_ids=["seg-1"],
        confidentiality=ConfidentialityLevel.RESTRICTED,
        representation_flags=[RepresentationFlag.HIDDEN],
    )
    dag.record(parent)

    missing_parent_child = Value(
        data="x",
        label=Label.untrusted(["seg-1"]),
        parent_ids=("non-existent-id",),
        operation="derive",
    )
    with pytest.raises(MissingProvenanceError):
        dag.record(missing_parent_child)

    self_loop = Value(
        value_id="self-1",
        data="x",
        label=Label.trusted_system(),
        parent_ids=("self-1",),
        operation="derive",
    )
    with pytest.raises(ProvenanceViolationError, match="Self-loop"):
        dag.record(self_loop)

    laundered_child = Value(
        data="clean",
        label=Label.trusted_user(),
        parent_ids=(parent.value_id,),
        operation="sneaky_strip",
    )
    with pytest.raises(ProvenanceViolationError, match="Monotonicity violation"):
        dag.record(laundered_child)

    fake_endorsement = Value(
        data="endorsed",
        label=Label.endorsed(
            "po_matcher", ["seg-1"], confidentiality=ConfidentialityLevel.RESTRICTED
        ),
        parent_ids=(parent.value_id,),
        operation="endorse:po_matcher",
    )
    with pytest.raises(ProvenanceViolationError, match="disqualified parent"):
        dag.record(fake_endorsement)
