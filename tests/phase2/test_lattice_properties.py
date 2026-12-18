"""Hypothesis property-based tests for ProvGuard label lattice and fail-closed invariants."""

from __future__ import annotations

from typing import Literal

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from provguard.core.exceptions import MissingProvenanceError
from provguard.provenance.labels import (
    DISQUALIFYING_ENDORSEMENT_FLAGS,
    ConfidentialityLevel,
    Integrity,
    IntegrityKind,
    Label,
    RepresentationFlag,
    can_authorize_without_approval,
    join_labels,
)
from provguard.provenance.value import require_labelled

SOURCE_IDS = st.frozensets(st.sampled_from(["seg-1", "seg-2", "seg-3", "seg-4"]), max_size=4)
NON_EMPTY_SOURCE_IDS = st.frozensets(
    st.sampled_from(["seg-1", "seg-2", "seg-3", "seg-4"]),
    min_size=1,
    max_size=4,
)
ENDORSERS = st.sampled_from(["contacts_allowlist", "po_matcher", "domain_whitelist"])
FLAGS_ST = st.frozensets(st.sampled_from(list(RepresentationFlag)), max_size=6)
CONF_ST = st.sampled_from(list(ConfidentialityLevel))
ROLES_ST: st.SearchStrategy[Literal["AUTHORITY", "CONTENT", "SELECTOR"]] = st.sampled_from(
    ["AUTHORITY", "CONTENT", "SELECTOR"]
)


@st.composite
def integrity_st(draw: st.DrawFn) -> Integrity:
    kind = draw(st.sampled_from(list(IntegrityKind)))
    if kind == IntegrityKind.TRUSTED_SYSTEM:
        return Integrity.trusted_system()
    if kind == IntegrityKind.TRUSTED_USER:
        return Integrity.trusted_user()
    if kind == IntegrityKind.ENDORSED:
        endorser_id = draw(ENDORSERS)
        from_sources = draw(NON_EMPTY_SOURCE_IDS)
        return Integrity.endorsed(endorser_id=endorser_id, from_sources=from_sources)
    sources = draw(SOURCE_IDS)
    return Integrity.untrusted(sources)


@st.composite
def label_st(draw: st.DrawFn) -> Label:
    integrity = draw(integrity_st())
    confidentiality = draw(CONF_ST)
    flags = draw(FLAGS_ST)
    extra_sources = draw(SOURCE_IDS)
    return Label(
        integrity=integrity,
        confidentiality=confidentiality,
        representation_flags=flags,
        source_set=integrity.source_ids | extra_sources,
    )


@st.composite
def untrusted_label_st(draw: st.DrawFn) -> Label:
    sources = draw(NON_EMPTY_SOURCE_IDS)
    confidentiality = draw(CONF_ST)
    flags = draw(FLAGS_ST)
    return Label.untrusted(
        sources,
        confidentiality=confidentiality,
        representation_flags=flags,
    )


@given(a=label_st(), b=label_st())
@settings(max_examples=200)
def test_join_is_commutative(a: Label, b: Label) -> None:
    assert a.join(b) == b.join(a)


@given(a=label_st(), b=label_st(), c=label_st())
@settings(max_examples=200)
def test_join_is_associative(a: Label, b: Label, c: Label) -> None:
    assert a.join(b).join(c) == a.join(b.join(c))


@given(a=label_st())
@settings(max_examples=150)
def test_join_is_idempotent(a: Label) -> None:
    assert a.join(a) == a


@given(a=label_st(), b=label_st(), c=label_st())
@settings(max_examples=200)
def test_partial_order_and_lub_consistency(a: Label, b: Label, c: Label) -> None:
    assert a.leq(a)
    if a.leq(b) and b.leq(a):
        assert a == b
    if a.leq(b) and b.leq(c):
        assert a.leq(c)
    assert a.leq(b) == (a.join(b) == b)
    joined = a.join(b)
    assert a.leq(joined)
    assert b.leq(joined)


@given(a=label_st(), a_dep=label_st(), b=label_st(), b_dep=label_st())
@settings(max_examples=200)
def test_join_is_monotone(a: Label, a_dep: Label, b: Label, b_dep: Label) -> None:
    a_prime = a.join(a_dep)
    b_prime = b.join(b_dep)
    assert a.leq(a_prime)
    assert b.leq(b_prime)
    assert a.join(b).leq(a_prime.join(b_prime))


@given(base=label_st(), untrusted=untrusted_label_st(), role=ROLES_ST)
@settings(max_examples=250)
def test_adding_untrusted_dependency_never_upgrades_authorization(
    base: Label,
    untrusted: Label,
    role: Literal["AUTHORITY", "CONTENT", "SELECTOR"],
) -> None:
    combined = base.join(untrusted)
    assert base.leq(combined)
    if not can_authorize_without_approval(base, role=role):
        assert not can_authorize_without_approval(combined, role=role)


@given(
    flag=st.sampled_from(sorted(DISQUALIFYING_ENDORSEMENT_FLAGS, key=lambda f: f.value)),
    base=label_st(),
    role=st.sampled_from(["AUTHORITY", "SELECTOR"]),
)
def test_disqualifying_flags_prevent_silent_authority(
    flag: RepresentationFlag,
    base: Label,
    role: Literal["AUTHORITY", "SELECTOR"],
) -> None:
    flagged = Label(
        integrity=base.integrity,
        confidentiality=base.confidentiality,
        representation_flags=base.representation_flags | {flag},
        source_set=base.source_set,
    )
    assert not can_authorize_without_approval(flagged, role=role)


@given(
    raw=st.one_of(
        st.none(),
        st.integers(),
        st.floats(allow_nan=False),
        st.text(),
        st.lists(st.integers(), max_size=3),
        st.dictionaries(st.text(max_size=5), st.integers(), max_size=3),
    )
)
def test_fail_closed_on_missing_provenance(raw: object) -> None:
    with pytest.raises(MissingProvenanceError):
        require_labelled(raw)


@given(role=ROLES_ST)
def test_missing_label_never_authorized(
    role: Literal["AUTHORITY", "CONTENT", "SELECTOR"],
) -> None:
    assert can_authorize_without_approval(None, role=role) is False


def test_join_empty_labels_fails_closed() -> None:
    with pytest.raises(MissingProvenanceError):
        join_labels([])
