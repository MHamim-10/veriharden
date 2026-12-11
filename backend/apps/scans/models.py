import uuid

from django.conf import settings
from django.db import models
from django.utils import timezone

from apps.core.models import ImmutableRecordError
from apps.domains.models import Domain


class Scan(models.Model):
    class Status(models.TextChoices):
        QUEUED = "queued", "Queued"
        RUNNING = "running", "Running"
        COMPLETED = "completed", "Completed"
        FAILED = "failed", "Failed"

    class Trigger(models.TextChoices):
        MANUAL = "manual", "Requested by the user"
        SCHEDULED = "scheduled", "Scheduled monitoring"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    domain = models.ForeignKey(Domain, on_delete=models.CASCADE, related_name="scans")
    trigger = models.CharField(max_length=16, choices=Trigger.choices, default=Trigger.MANUAL)
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    hostname = models.CharField(max_length=253)  # snapshot at queue time
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.QUEUED)
    engine_version = models.CharField(max_length=32, blank=True)
    ruleset_version = models.CharField(max_length=32, blank=True)
    score = models.PositiveSmallIntegerField(null=True, blank=True)
    score_complete = models.BooleanField(default=False)
    resolved_ips = models.JSONField(default=dict, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    error_code = models.CharField(max_length=64, blank=True)
    error_detail = models.CharField(max_length=500, blank=True)
    queued_at = models.DateTimeField(default=timezone.now)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    locked_until = models.DateTimeField(null=True, blank=True)
    attempts = models.PositiveSmallIntegerField(default=0)

    class Meta:
        ordering = ["-queued_at"]
        indexes = [
            models.Index(fields=["domain", "queued_at"], name="scan_domain_time"),
            models.Index(fields=["status", "queued_at"], name="scan_queue"),
            models.Index(fields=["requested_by", "queued_at"], name="scan_user_time"),
        ]

    def __str__(self) -> str:
        return f"{self.hostname} {self.status} {self.queued_at:%Y-%m-%d %H:%M}"


class CheckResult(models.Model):
    """One check's outcome in one scan. Immutable once written: it is evidence."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    scan = models.ForeignKey(Scan, on_delete=models.CASCADE, related_name="results")
    check_id = models.CharField(max_length=64)
    category = models.CharField(max_length=16)
    subject = models.CharField(max_length=200, blank=True)
    fingerprint = models.CharField(max_length=32)
    status = models.CharField(max_length=16)
    severity = models.CharField(max_length=16)
    title = models.CharField(max_length=200)
    summary = models.TextField()
    evidence = models.JSONField(default=dict, blank=True)
    remediation_version = models.PositiveIntegerField(default=0)
    observed_at = models.DateTimeField()

    class Meta:
        ordering = ["category", "check_id", "subject"]
        constraints = [models.UniqueConstraint(fields=["scan", "fingerprint"], name="uniq_result_per_scan")]
        indexes = [models.Index(fields=["scan", "status"], name="result_scan_status")]

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise ImmutableRecordError("Check results are evidence and cannot be changed.")
        super().save(*args, **kwargs)


class FindingState(models.Model):
    """Lifecycle of one finding (fingerprint) on one domain, across scans."""

    class State(models.TextChoices):
        OPEN = "open", "Open"
        RESOLVED = "resolved", "Resolved"
        REOPENED = "reopened", "Reopened"
        ACCEPTED_RISK = "accepted_risk", "Accepted risk"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    domain = models.ForeignKey(Domain, on_delete=models.CASCADE, related_name="finding_states")
    fingerprint = models.CharField(max_length=32)
    check_id = models.CharField(max_length=64)
    subject = models.CharField(max_length=200, blank=True)
    title = models.CharField(max_length=200)
    severity = models.CharField(max_length=16)
    state = models.CharField(max_length=16, choices=State.choices)
    first_seen_scan = models.ForeignKey(Scan, null=True, on_delete=models.SET_NULL, related_name="+")
    last_seen_scan = models.ForeignKey(Scan, null=True, on_delete=models.SET_NULL, related_name="+")
    resolved_by_scan = models.ForeignKey(Scan, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    note = models.CharField(max_length=500, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["state", "check_id", "subject"]
        constraints = [models.UniqueConstraint(fields=["domain", "fingerprint"], name="uniq_finding_per_domain")]
        indexes = [models.Index(fields=["domain", "state"], name="finding_domain_state")]
