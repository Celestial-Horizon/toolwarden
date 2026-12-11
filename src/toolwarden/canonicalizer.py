"""Payload canonicalization.

Normalizes tool arguments and tool results into a canonical text form before policy matching
and ML inspection, so that encoding tricks (Unicode confusables, zero-width characters, nested
encodings) cannot be used to evade detection.
"""

from __future__ import annotations

from typing import Any


def canonicalize_text(text: str) -> str:
    """Return the canonical form of a single string."""
    raise NotImplementedError


def extract_text_segments(payload: Any) -> list[str]:
    """Collect every string value found in a JSON-like ``payload``, depth-first."""
    raise NotImplementedError


def canonicalize_payload(payload: Any) -> str:
    """Flatten a JSON-like ``payload`` into one canonical string for inspection."""
    raise NotImplementedError
