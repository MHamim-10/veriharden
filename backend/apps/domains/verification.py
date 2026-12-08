"""DNS TXT ownership verification values. Pure functions, no Django.

The expected TXT value is derived as HMAC(secret, challenge id), so nothing
secret is stored and the value can be shown again at any time. The value is
public once published in DNS; what proves ownership is the ability to publish it.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterable

RECORD_PREFIX = "_veriharden"
VALUE_PREFIX = "veriharden-verification="


def record_name(hostname: str) -> str:
    return f"{RECORD_PREFIX}.{hostname}"


def expected_value(secret: str | bytes, challenge_id: str) -> str:
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    digest = hmac.new(key, f"domain-challenge:{challenge_id}".encode(), hashlib.sha256).hexdigest()
    return VALUE_PREFIX + digest[:40]


def value_present(observed: Iterable[str], expected: str) -> bool:
    found = False
    for value in observed:
        # compare every value in constant time; do not stop early
        if hmac.compare_digest(value.strip().encode(), expected.encode()):
            found = True
    return found
