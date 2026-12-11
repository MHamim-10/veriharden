import uuid

from django.conf import settings
from django.db import models
from django.utils import timezone

from apps.domains.models import Domain
from apps.scans.models import Scan


class ShareLink(models.Model):
    """A read-only, expiring link to one report.

    Only a SHA-256 hash of the link's secret token is stored, so a database
    leak does not reveal working links. The owner sees the full link once, when
    it is created; after that it can be revoked but not shown again.
    """

    class Kind(models.TextChoices):
        SCAN = "scan", "Assessment report"
        COMPARISON = "comparison", "Remediation proof"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    domain = models.ForeignKey(Domain, on_delete=models.CASCADE, related_name="share_links")
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    kind = models.CharField(max_length=16, choices=Kind.choices)
    scan = models.ForeignKey(Scan, on_delete=models.CASCADE, related_name="+")  # the report, or the later scan of a comparison
    base_scan = models.ForeignKey(Scan, null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    token_hash = models.CharField(max_length=64, unique=True)
    token_hint = models.CharField(max_length=8)  # last characters, to tell links apart
    label = models.CharField(max_length=100, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)
    view_count = models.PositiveIntegerField(default=0)
    last_viewed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["domain", "created_at"], name="share_domain_time")]

    @property
    def is_active(self) -> bool:
        return self.revoked_at is None and self.expires_at > timezone.now()

    def __str__(self) -> str:
        return f"{self.kind} share for {self.domain_id} (...{self.token_hint})"
