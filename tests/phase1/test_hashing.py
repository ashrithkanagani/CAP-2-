"""Tests for SHA-256 hashing and streaming upload byte limits."""

from __future__ import annotations

import hashlib
import io

import pytest

from provguard.core.exceptions import FileTooLargeError
from provguard.ingest.hashing import compute_sha256, read_and_hash_stream


def test_compute_sha256_matches_hashlib() -> None:
    payload = b"provguard-test-payload"
    digest = compute_sha256(payload)
    assert digest.algorithm == "sha256"
    assert digest.hex_digest == hashlib.sha256(payload).hexdigest()
    assert digest.byte_length == len(payload)


def test_read_and_hash_stream_exact_boundary() -> None:
    payload = b"a" * 128
    data, digest = read_and_hash_stream(io.BytesIO(payload), max_bytes=128, chunk_size=32)
    assert data == payload
    assert digest.byte_length == 128
    assert digest.hex_digest == hashlib.sha256(payload).hexdigest()


def test_read_and_hash_stream_rejects_oversized_payload() -> None:
    payload = b"b" * 129
    with pytest.raises(FileTooLargeError, match="exceeds maximum"):
        read_and_hash_stream(io.BytesIO(payload), max_bytes=128, chunk_size=32)


def test_read_and_hash_stream_validates_positive_params() -> None:
    with pytest.raises(ValueError, match="max_bytes"):
        read_and_hash_stream(io.BytesIO(b"x"), max_bytes=0)
    with pytest.raises(ValueError, match="chunk_size"):
        read_and_hash_stream(io.BytesIO(b"x"), max_bytes=10, chunk_size=0)
