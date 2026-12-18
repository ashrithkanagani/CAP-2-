"""Streaming cryptographic hashing with byte-limit enforcement."""

from __future__ import annotations

import hashlib
from typing import BinaryIO

from provguard.core.exceptions import FileTooLargeError
from provguard.core.types import HashDigest


def compute_sha256(data: bytes) -> HashDigest:
    """Compute a SHA-256 digest over an in-memory byte buffer."""
    digest = hashlib.sha256(data).hexdigest()
    return HashDigest(algorithm="sha256", hex_digest=digest, byte_length=len(data))


def read_and_hash_stream(
    stream: BinaryIO,
    max_bytes: int,
    chunk_size: int = 65536,
) -> tuple[bytes, HashDigest]:
    """Read a binary stream incrementally while enforcing max_bytes and computing SHA-256."""
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")

    hasher = hashlib.sha256()
    chunks: list[bytes] = []
    total_bytes = 0

    while True:
        chunk = stream.read(chunk_size)
        if not chunk:
            break
        total_bytes += len(chunk)
        if total_bytes > max_bytes:
            raise FileTooLargeError(f"Upload exceeds maximum allowed size of {max_bytes} bytes")
        hasher.update(chunk)
        chunks.append(chunk)

    payload = b"".join(chunks)
    digest = HashDigest(algorithm="sha256", hex_digest=hasher.hexdigest(), byte_length=total_bytes)
    return payload, digest
