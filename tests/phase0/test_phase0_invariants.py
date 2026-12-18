"""Phase 0 tests: frozen split integrity, dev-only guard, and recon/preregistration checks."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from provguard.core.exceptions import SplitIntegrityError, SplitLeakageError
from provguard.eval.splits import (
    DEFAULT_FROZEN_SPLIT_HASH_PATH,
    DEFAULT_FROZEN_SPLIT_PATH,
    assert_dev_only,
    extract_split_sets,
    verify_frozen_split,
)


def test_frozen_split_verifies_and_is_disjoint() -> None:
    data = verify_frozen_split()
    dev_ids, test_ids = extract_split_sets(data)
    assert len(dev_ids) > 0
    assert len(test_ids) > 0
    assert dev_ids.isdisjoint(test_ids)


def test_frozen_split_refuses_hash_mismatch(tmp_path: Path) -> None:
    split_copy = tmp_path / "frozen_split.json"
    hash_copy = tmp_path / "frozen_split.sha256"

    split_bytes = DEFAULT_FROZEN_SPLIT_PATH.read_bytes()
    split_copy.write_bytes(split_bytes)
    hash_copy.write_bytes(DEFAULT_FROZEN_SPLIT_HASH_PATH.read_bytes())

    # Valid copy passes
    verify_frozen_split(split_copy, hash_copy)

    # Tampered split fails closed
    tampered = split_bytes.replace(b'"1.0"', b'"1.1"', 1)
    split_copy.write_bytes(tampered)
    with pytest.raises(SplitIntegrityError, match="SHA-256 mismatch"):
        verify_frozen_split(split_copy, hash_copy)


def test_assert_dev_only_refuses_test_task_ids() -> None:
    data = verify_frozen_split()
    dev_ids, test_ids = extract_split_sets(data)

    # Pure dev subset passes
    assert_dev_only(sorted(dev_ids)[:10])

    # Any test task ID (MM, v1, or adaptive) raises SplitLeakageError
    sample_test = next(iter(sorted(test_ids)))
    with pytest.raises(SplitLeakageError, match="frozen test task IDs"):
        assert_dev_only([*sorted(dev_ids)[:3], sample_test])


def test_frozen_split_rejects_overlap_even_if_rehashed(tmp_path: Path) -> None:
    split_copy = tmp_path / "frozen_split.json"
    hash_copy = tmp_path / "frozen_split.sha256"
    payload = json.loads(DEFAULT_FROZEN_SPLIT_PATH.read_text(encoding="utf-8"))
    payload["agentdojo_mm"]["dev"].append(payload["agentdojo_mm"]["test"][0])
    raw = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    split_copy.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    hash_copy.write_text(f"{digest}  frozen_split.json\n", encoding="utf-8")

    with pytest.raises(SplitIntegrityError, match="overlapping dev and test"):
        verify_frozen_split(split_copy, hash_copy)


def test_phase0_docs_exist() -> None:
    assert Path("PREREGISTRATION.md").exists()
    assert Path("docs/sgcrs_recon.md").exists()
