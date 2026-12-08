"""Database-backed rate limiting (no Redis on the free tier).

``check`` raises if the limit is already reached; ``record`` counts an
attempt; ``hit`` does both. Identifiers are hashed before storage.
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import timedelta

from django.utils import timezone

from .models import RateLimitEvent


class RateLimitExceeded(Exception):
    def __init__(self, retry_after: int):
        super().__init__(f"Rate limit exceeded; retry after {retry_after} seconds")
        self.retry_after = max(1, int(retry_after))


def _key(scope: str, identifier: str) -> str:
    digest = hashlib.sha256(identifier.strip().lower().encode("utf-8")).hexdigest()[:40]
    return f"{scope}:{digest}"[:128]


def check(scope: str, identifier: str, *, limit: int, window: int) -> None:
    now = timezone.now()
    events = RateLimitEvent.objects.filter(key=_key(scope, identifier), created_at__gte=now - timedelta(seconds=window))
    if events.count() >= limit:
        oldest = events.order_by("created_at").values_list("created_at", flat=True).first()
        retry_after = (oldest + timedelta(seconds=window) - now).total_seconds() if oldest else window
        raise RateLimitExceeded(int(retry_after) + 1)


def record(scope: str, identifier: str) -> None:
    now = timezone.now()
    RateLimitEvent.objects.create(key=_key(scope, identifier), created_at=now)
    if secrets.randbelow(100) == 0:  # occasional cleanup of old rows
        RateLimitEvent.objects.filter(created_at__lt=now - timedelta(days=2)).delete()


def hit(scope: str, identifier: str, *, limit: int, window: int) -> None:
    check(scope, identifier, limit=limit, window=window)
    record(scope, identifier)
