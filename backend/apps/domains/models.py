import uuid

from django.conf import settings
from django.db import models
from django.db.models import Q
from django.utils import timezone


class Monitoring(models.TextChoices):
    OFF = "off", "Off"
    DAILY = "daily", "Daily"
    WEEKLY = "weekly", "Weekly"
    MONTHLY = "monthly", "Monthly"


class Domain(models.Model):
    class Status(models.TextChoices):
        PENDING = "pending", "Pending verification"
        VERIFIED = "verified", "Verified"
        LAPSED = "lapsed", "Verification lapsed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="domains")
    hostname = models.CharField(max_length=253)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PENDING)
    verified_at = models.DateTimeField(null=True, blank=True)
    last_verified_at = models.DateTimeField(null=True, blank=True)
    authorization_attested_at = models.DateTimeField()
    created_at = models.DateTimeField(default=timezone.now)
    deleted_at = models.DateTimeField(null=True, blank=True)
    # Scheduled re-assessment ("monitoring") and email alerts.
    monitoring_frequency = models.CharField(max_length=16, choices=Monitoring.choices, default=Monitoring.OFF)
    monitoring_alerts = models.BooleanField(default=True)
    next_scheduled_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["hostname"]
        constraints = [
            models.UniqueConstraint(
                fields=["user", "hostname"],
                condition=Q(deleted_at__isnull=True),
                name="uniq_active_domain_per_user",
            )
        ]
        indexes = [
            models.Index(fields=["user", "deleted_at"], name="domain_user_active"),
            models.Index(fields=["monitoring_frequency", "next_scheduled_at"], name="domain_schedule_due"),
        ]

    def __str__(self) -> str:
        return self.hostname


class VerificationChallenge(models.Model):
    """One DNS TXT challenge. The expected value is derived, never stored."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    domain = models.ForeignKey(Domain, on_delete=models.CASCADE, related_name="challenges")
    created_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField()
    verified_at = models.DateTimeField(null=True, blank=True)
    attempts = models.PositiveIntegerField(default=0)
    last_checked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["domain", "created_at"], name="challenge_domain_time")]

    @property
    def is_expired(self) -> bool:
        return self.verified_at is None and self.expires_at <= timezone.now()
