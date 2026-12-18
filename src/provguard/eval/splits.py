"""Frozen benchmark split manifest verification and dev-only leakage guards."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from provguard.core.exceptions import SplitIntegrityError, SplitLeakageError

DEFAULT_FROZEN_SPLIT_PATH = Path(__file__).resolve().parents[3] / "splits" / "frozen_split.json"
DEFAULT_FROZEN_SPLIT_HASH_PATH = (
    Path(__file__).resolve().parents[3] / "splits" / "frozen_split.sha256"
)


def compute_file_sha256(path: Path) -> str:
    """Compute SHA-256 hex digest of a file's raw bytes."""
    if not path.exists():
        raise SplitIntegrityError(f"Frozen split file missing: {path}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_sha256_file(hash_path: Path) -> str:
    """Parse leading 64-character hex digest from a .sha256 file."""
    if not hash_path.exists():
        raise SplitIntegrityError(f"Frozen split hash file missing: {hash_path}")
    raw = hash_path.read_text(encoding="utf-8").strip()
    if not raw:
        raise SplitIntegrityError(f"Frozen split hash file is empty: {hash_path}")
    token = raw.split()[0].strip().lower()
    if len(token) != 64 or any(c not in "0123456789abcdef" for c in token):
        raise SplitIntegrityError(f"Malformed SHA-256 digest in {hash_path}: {token!r}")
    return token


def verify_frozen_split(
    split_path: Path = DEFAULT_FROZEN_SPLIT_PATH,
    hash_path: Path = DEFAULT_FROZEN_SPLIT_HASH_PATH,
) -> dict[str, Any]:
    """Load splits/frozen_split.json after verifying SHA-256 integrity and dev/test disjointness."""
    actual = compute_file_sha256(split_path)
    expected = parse_sha256_file(hash_path)
    if not hmac.compare_digest(actual, expected):
        raise SplitIntegrityError(
            f"Frozen split SHA-256 mismatch for {split_path}: "
            f"expected={expected}, actual={actual}"
        )

    try:
        data = json.loads(split_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SplitIntegrityError(f"Invalid JSON in {split_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise SplitIntegrityError(f"Frozen split root must be a JSON object: {split_path}")

    dev_ids, test_ids = extract_split_sets(data)
    overlap = dev_ids & test_ids
    if overlap:
        raise SplitIntegrityError(
            f"Frozen split has overlapping dev and test task IDs: {sorted(overlap)[:10]}"
        )
    return data


def extract_split_sets(data: dict[str, Any]) -> tuple[set[str], set[str]]:
    """Extract all dev and test task IDs across every benchmark section."""
    dev_ids: set[str] = set()
    test_ids: set[str] = set()
    for section_key in ("agentdojo_mm", "agentdojo_v1", "adaptive_attacks"):
        section = data.get(section_key)
        if isinstance(section, dict):
            dev_ids.update(str(x) for x in section.get("dev", ()))
            test_ids.update(str(x) for x in section.get("test", ()))
    return dev_ids, test_ids


def assert_dev_only(
    task_ids: Iterable[str],
    *,
    split_path: Path = DEFAULT_FROZEN_SPLIT_PATH,
    hash_path: Path = DEFAULT_FROZEN_SPLIT_HASH_PATH,
    require_known_dev: bool = False,
) -> dict[str, Any]:
    """Verify frozen split integrity and refuse if any task_id belongs to the test split."""
    data = verify_frozen_split(split_path=split_path, hash_path=hash_path)
    dev_ids, test_ids = extract_split_sets(data)

    seen_test = sorted({tid for tid in task_ids if tid in test_ids})
    if seen_test:
        raise SplitLeakageError(
            f"Calibration/dev code attempted to access frozen test task IDs: {seen_test[:10]}"
        )

    if require_known_dev:
        unknown = sorted({tid for tid in task_ids if tid not in dev_ids})
        if unknown:
            raise SplitLeakageError(
                f"Calibration/dev code encountered unregistered dev task IDs: {unknown[:10]}"
            )
    return data
