"""Deterministic clock implementations."""

from __future__ import annotations

from datetime import UTC, datetime


class SystemClock:
    """UTC wall-clock provider."""

    def now(self) -> datetime:
        """Return the current timezone-aware UTC timestamp."""
        return datetime.now(UTC)
