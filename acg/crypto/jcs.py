"""JSON Canonicalization Scheme (RFC 8785), sandbox subset.

Sorted keys, no whitespace, UTF-8. Floats are rejected: every amount in UCP/AP2
is integer minor units, and JCS number serialization (ECMAScript rules) is the
part of RFC 8785 a plain json.dumps does not reproduce. Key ordering uses code
points, which equals RFC 8785's UTF-16 ordering for BMP characters.
"""
from __future__ import annotations

import json
from typing import Any


class CanonicalizationError(ValueError):
    pass


def _check(value: Any, path: str = "$") -> None:
    if isinstance(value, float):
        raise CanonicalizationError(f"float at {path}: use integer minor units")
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise CanonicalizationError(f"non-string key at {path}")
            _check(v, f"{path}.{k}")
    elif isinstance(value, list):
        for i, v in enumerate(value):
            _check(v, f"{path}[{i}]")


def canonicalize(value: Any) -> bytes:
    _check(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
