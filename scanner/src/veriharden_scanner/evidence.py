"""Make evidence safe to store and display.

Everything in evidence comes from the scanned site, so it is untrusted. This
module only bounds its size and shape; escaping happens where it is rendered.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

MAX_STRING = 1000
MAX_ITEMS = 50
MAX_DEPTH = 4


def clip(value: str, limit: int = MAX_STRING) -> str:
    value = "".join(ch if ch.isprintable() or ch in "\t" else "�" for ch in value)
    if len(value) <= limit:
        return value
    return value[: limit - 1] + "…"


def clean(value: Any, depth: int = 0) -> Any:
    """Return a JSON-serialisable, size-bounded copy of ``value``."""
    if depth > MAX_DEPTH:
        return "…"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, bytes):
        return clip(value.decode("latin-1"))
    if isinstance(value, str):
        return clip(value)
    if isinstance(value, dict):
        out = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= MAX_ITEMS:
                out["…"] = f"{len(value) - MAX_ITEMS} more"
                break
            out[clip(str(key), 100)] = clean(item, depth + 1)
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        items = list(value)
        cleaned = [clean(item, depth + 1) for item in items[:MAX_ITEMS]]
        if len(items) > MAX_ITEMS:
            cleaned.append(f"… {len(items) - MAX_ITEMS} more")
        return cleaned
    return clip(str(value))
