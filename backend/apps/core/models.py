from django.db import models
from django.utils import timezone


class ImmutableRecordError(RuntimeError):
    """Raised when code tries to change a record that must stay as written."""


class RateLimitEvent(models.Model):
    """One counted attempt for a rate-limited action. Keys are hashed."""

    key = models.CharField(max_length=128)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        indexes = [models.Index(fields=["key", "created_at"], name="ratelimit_key_time")]
