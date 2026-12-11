"""Scheduled re-assessment ("monitoring") and email alerts.

The scan worker calls ``enqueue_due_scans`` about once a minute. A domain is
due when monitoring is on and ``next_scheduled_at`` has passed. After a
scheduled scan finishes, ``after_scheduled_scan`` compares it with the previous
completed scan and emails the owner when something got worse.

On the free hosting tier the API (and its worker) sleeps when idle, so a
scheduled scan runs the next time the service is awake. A GitHub Actions
workflow wakes it every few hours (.github/workflows/wake.yml).
"""

from __future__ import annotations

import logging
from datetime import timedelta

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from api.errors import ApiProblem
from apps.audit.services import log_event
from apps.domains.models import Domain, Monitoring

from .compare import SEVERITY_RANK, compare_results
from .models import Scan
from .serializers import comparable_results

log = logging.getLogger("veriharden.monitoring")

INTERVALS = {
    Monitoring.DAILY: timedelta(days=1),
    Monitoring.WEEKLY: timedelta(days=7),
    Monitoring.MONTHLY: timedelta(days=30),
}
ACTIVE = (Scan.Status.QUEUED, Scan.Status.RUNNING)
ALERT_SEVERITIES = ("critical", "high", "medium", "low")
CHANGE_WORDS = {"regressed": "newly failing", "new": "new finding", "persisting": "got worse"}


def first_run_at(domain: Domain, frequency: str, now=None):
    """When the first scheduled scan should run after monitoring is switched on:
    one interval after the latest assessment, or straight away if that is overdue."""
    now = now or timezone.now()
    latest = domain.scans.exclude(status=Scan.Status.FAILED).order_by("-queued_at").values_list("queued_at", flat=True).first()
    if latest is None:
        return now
    return max(now, latest + INTERVALS[frequency])


def set_monitoring(user, domain: Domain, frequency: str, alerts: bool, request=None) -> Domain:
    if frequency not in Monitoring.values:
        raise ApiProblem(422, "invalid_frequency", "Choose off, daily, weekly or monthly.")
    if frequency != Monitoring.OFF and domain.status != Domain.Status.VERIFIED:
        raise ApiProblem(409, "domain_not_verified", "Verify ownership first", "Only verified domains can be monitored.")
    changed_frequency = frequency != domain.monitoring_frequency
    domain.monitoring_frequency = frequency
    domain.monitoring_alerts = alerts
    if frequency == Monitoring.OFF:
        domain.next_scheduled_at = None
    elif changed_frequency or domain.next_scheduled_at is None:
        domain.next_scheduled_at = first_run_at(domain, frequency)
    domain.save(update_fields=["monitoring_frequency", "monitoring_alerts", "next_scheduled_at"])
    log_event("monitoring.updated", user=user, request=request, target=domain, frequency=frequency, alerts=alerts)
    return domain


def enqueue_due_scans(now=None) -> int:
    """Queue a scheduled scan for every due domain. Returns how many were queued."""
    limits = settings.VERIHARDEN
    if not limits.get("SCHEDULED_SCANS_ENABLED", True):
        return 0
    now = now or timezone.now()
    queued = 0
    with transaction.atomic():
        due = list(
            Domain.objects.select_for_update(skip_locked=True, of=("self",))
            .select_related("user")
            .filter(
                deleted_at__isnull=True,
                monitoring_frequency__in=list(INTERVALS),
                next_scheduled_at__isnull=False,
                next_scheduled_at__lte=now,
            )
            .order_by("next_scheduled_at")[: limits.get("SCHEDULED_SCANS_PER_CHECK", 20)]
        )
        for domain in due:
            domain.next_scheduled_at = now + INTERVALS[domain.monitoring_frequency]
            domain.save(update_fields=["next_scheduled_at"])
            if domain.status != Domain.Status.VERIFIED or not domain.user.is_active:
                continue
            if Scan.objects.filter(domain=domain, status__in=ACTIVE).exists():
                continue
            scan = Scan.objects.create(
                domain=domain,
                requested_by=domain.user,
                hostname=domain.hostname,
                trigger=Scan.Trigger.SCHEDULED,
                queued_at=now,
            )
            log_event("scan.scheduled", target=scan, hostname=domain.hostname, frequency=domain.monitoring_frequency)
            queued += 1
    if queued:
        log.info("Queued %d scheduled assessment(s)", queued)
    return queued


# --- alerts ---------------------------------------------------------------------------


def notable_changes(entries: list[dict]) -> list[dict]:
    """Comparison entries worth an email: new or regressed findings (not
    informational ones), and findings whose severity got worse."""
    notable = []
    for entry in entries:
        severity = entry.get("target_severity") or "info"
        if entry["change"] in ("regressed", "new") and severity in ALERT_SEVERITIES:
            notable.append(entry)
        elif entry["change"] == "persisting":
            before = SEVERITY_RANK.get(entry.get("base_severity") or "info", 4)
            after = SEVERITY_RANK.get(severity, 4)
            if after < before and severity in ALERT_SEVERITIES:
                notable.append(entry)
    return notable


def _links(scan: Scan, previous: Scan | None = None) -> dict:
    origin = settings.FRONTEND_ORIGIN
    links = {"scan": f"{origin}/scans/{scan.id}", "domain": f"{origin}/domains/{scan.domain_id}"}
    if previous is not None:
        links["compare"] = f"{origin}/domains/{scan.domain_id}/compare?base={previous.id}&target={scan.id}"
    return links


def _footer(links: dict, hostname: str) -> str:
    return (
        f"\n\nYou get this email because monitoring is on for {hostname}. "
        f"Change how often it runs, or turn alerts off, on the domain page:\n{links['domain']}\n"
    )


def _send(user, subject: str, text: str) -> bool:
    from apps.accounts.emails import send_email  # imported late: accounts is optional in unit tests

    return send_email(user.email, subject, text)


def after_scheduled_scan(scan: Scan) -> None:
    """Email the owner if a scheduled scan found something worse, or could not run."""
    domain = Domain.objects.select_related("user").get(pk=scan.domain_id)
    user = domain.user
    if scan.status == Scan.Status.FAILED:
        _after_failure(domain, user, scan)
        return
    if not domain.monitoring_alerts or not user.is_active or not user.email_verified:
        return
    previous = (
        domain.scans.filter(status=Scan.Status.COMPLETED, completed_at__lt=scan.completed_at)
        .exclude(pk=scan.pk)
        .order_by("-completed_at")
        .first()
    )
    if previous is None:
        return  # the first assessment is the baseline
    comparison = compare_results(comparable_results(previous), comparable_results(scan))
    changes = notable_changes(comparison["entries"])
    if not changes:
        return
    links = _links(scan, previous)
    lines = []
    for entry in changes[:20]:
        severity = (entry.get("target_severity") or "info").upper()
        lines.append(f"- [{severity}] {entry['title']}: {CHANGE_WORDS.get(entry['change'], entry['change'])}")
        if entry.get("target_summary"):
            lines.append(f"  {entry['target_summary']}")
    if len(changes) > 20:
        lines.append(f"- ... and {len(changes) - 20} more")
    score_line = ""
    if previous.score is not None and scan.score is not None:
        score_line = f" (score {previous.score} -> {scan.score})"
    count = len(changes)
    subject = f"VeriHarden: {count} change{'s' if count != 1 else ''} need{'s' if count == 1 else ''} attention on {scan.hostname}"
    text = (
        f"The scheduled assessment of {scan.hostname} found changes since the previous assessment{score_line}:\n\n"
        + "\n".join(lines)
        + f"\n\nFull results:\n{links['scan']}\n\nBefore-and-after comparison:\n{links['compare']}"
        + _footer(links, scan.hostname)
    )
    sent = _send(user, subject, text)
    log_event("monitoring.alert_sent", user=user, target=scan, changes=count, delivered=sent)


def _after_failure(domain: Domain, user, scan: Scan) -> None:
    links = _links(scan)
    if scan.error_code == "ownership_lapsed":
        # Nothing can be assessed until ownership is proven again: stop scheduling.
        domain.monitoring_frequency = Monitoring.OFF
        domain.next_scheduled_at = None
        domain.save(update_fields=["monitoring_frequency", "next_scheduled_at"])
        log_event("monitoring.paused", user=user, target=domain, reason="ownership_lapsed")
        if user.is_active and user.email_verified:
            _send(
                user,
                f"VeriHarden: monitoring paused for {scan.hostname}",
                f"The scheduled assessment of {scan.hostname} could not run because the _veriharden TXT record "
                "is no longer published, so ownership can no longer be confirmed.\n\n"
                f"Monitoring has been switched off. Verify the domain again to restart it:\n{links['domain']}\n",
            )
        return
    if not domain.monitoring_alerts or not user.is_active or not user.email_verified:
        return
    earlier = (
        domain.scans.filter(trigger=Scan.Trigger.SCHEDULED, queued_at__lt=scan.queued_at)
        .exclude(pk=scan.pk)
        .order_by("-queued_at")
        .first()
    )
    if earlier is not None and earlier.status == Scan.Status.FAILED and earlier.error_code == scan.error_code:
        return  # already told them about this problem
    _send(
        user,
        f"VeriHarden: scheduled assessment of {scan.hostname} failed",
        f"The scheduled assessment of {scan.hostname} could not be completed:\n\n{scan.error_detail}\n\n"
        f"Details:\n{links['scan']}" + _footer(links, scan.hostname),
    )
    log_event("monitoring.failure_alert_sent", user=user, target=scan, error_code=scan.error_code)
