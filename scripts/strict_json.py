"""Strict JSON decoding for security-sensitive metadata."""
from __future__ import annotations
import json
from typing import Any

def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key!r}")
        result[key] = value
    return result

def loads(data: str | bytes | bytearray) -> Any:
    """Decode JSON while rejecting duplicate keys at every object depth."""
    return json.loads(data, object_pairs_hook=_unique_object)
