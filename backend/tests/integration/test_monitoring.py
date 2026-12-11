"""Scheduled re-assessment and email alerts."""

from datetime import timedelta

import pytest
from django.core import mail
from django.core.management import call_command
from django.utils import timezone

from apps.domains.models import Domain
from apps.scans import monitoring
from apps.scans.models import Scan
from tests.conftest import Api, make_report, run_worker_once
from veriharden_scanner import AssessmentError
from veriharden_scanner.results import Severity, Status

pytestmark = pytest.mark.django_db


def _monitor(api, domain, frequency="weekly", alerts=True):
    return api.put(f"/domains/{domain.id}/monitoring", {"frequency": frequency, "alerts": alerts})


def _due(domain):
    Domain.objects.filter(pk=domain.pk).update(next_scheduled_at=timezone.now() - timedelta(minutes=1))


def _run_scheduled(fake_scanner, domain, report=None, error=None):
    _due(domain)
    fake_scanner.next_report = report
    fake_scanner.next_error = error
    assert monitoring.enqueue_due_scans() == 1
    run_worker_once()
    return Scan.objects.filter(domain=domain).order_by("-queued_at").first()


def test_turning_monitoring_on_and_off(as_user, verified_domain):
    response = _monitor(as_user, verified_domain, "weekly")
    assert response.status_code == 200, response.content
    body = response.json()["monitoring"]
    assert body["frequency"] == "weekly" and body["alerts"] is True
    # no assessment yet: the first scheduled one is due straight away
    verified_domain.refresh_from_db()
    assert verified_domain.next_scheduled_at <= timezone.now()

    off = _monitor(as_user, verified_domain, "off").json()["monitoring"]
    assert off == {"frequency": "off", "alerts": True, "next_scheduled_at": None}
    assert _monitor(as_user, verified_domain, "hourly").status_code == 422
    assert as_user.put(f"/domains/{verified_domain.id}/monitoring", {"frequency": "daily", "x": 1}).status_code == 422


def test_first_run_follows_the_latest_assessment(as_user, verified_domain, fake_scanner):
    as_user.post(f"/domains/{verified_domain.id}/scans")
    run_worker_once()
    latest = Scan.objects.get()
    _monitor(as_user, verified_domain, "monthly")
    verified_domain.refresh_from_db()
    assert verified_domain.next_scheduled_at == latest.queued_at + timedelta(days=30)
    assert monitoring.enqueue_due_scans() == 0  # not due yet


def test_unverified_domains_cannot_be_monitored(as_user):
    domain = as_user.post("/domains", {"hostname": "example.org", "authorization_confirmed": True}).json()
    response = as_user.put(f"/domains/{domain['id']}/monitoring", {"frequency": "daily"})
    assert response.status_code == 409 and response.json()["code"] == "domain_not_verified"
    assert as_user.put(f"/domains/{domain['id']}/monitoring", {"frequency": "off"}).status_code == 200


def test_due_domains_are_queued_once(as_user, verified_domain, fake_scanner, settings):
    _monitor(as_user, verified_domain, "daily")
    _due(verified_domain)
    before = timezone.now()
    assert monitoring.enqueue_due_scans() == 1
    scan = Scan.objects.get()
    assert scan.trigger == "scheduled" and scan.requested_by_id == verified_domain.user_id
    verified_domain.refresh_from_db()
    assert verified_domain.next_scheduled_at >= before + timedelta(days=1) - timedelta(seconds=5)
    assert monitoring.enqueue_due_scans() == 0  # next run is tomorrow
    _due(verified_domain)
    assert monitoring.enqueue_due_scans() == 0  # one is already queued
    settings.VERIHARDEN = {**settings.VERIHARDEN, "SCHEDULED_SCANS_ENABLED": False}
    run_worker_once()
    _due(verified_domain)
    assert monitoring.enqueue_due_scans() == 0  # switched off for the whole service


def test_deleted_and_lapsed_domains_are_skipped(as_user, verified_domain):
    _monitor(as_user, verified_domain, "daily")
    Domain.objects.filter(pk=verified_domain.pk).update(status=Domain.Status.LAPSED)
    _due(verified_domain)
    assert monitoring.enqueue_due_scans() == 0
    Domain.objects.filter(pk=verified_domain.pk).update(status=Domain.Status.VERIFIED, deleted_at=timezone.now())
    _due(verified_domain)
    assert monitoring.enqueue_due_scans() == 0
    assert not Scan.objects.exists()


def test_scheduled_scans_do_not_use_the_daily_manual_limit(as_user, verified_domain, fake_scanner, settings):
    settings.VERIHARDEN = {**settings.VERIHARDEN, "SCANS_PER_USER_PER_DAY": 1, "SCAN_COOLDOWN_SECONDS": 0}
    _monitor(as_user, verified_domain, "daily")
    _run_scheduled(fake_scanner, verified_domain)
    assert as_user.post(f"/domains/{verified_domain.id}/scans").status_code == 202
    assert as_user.get("/dashboard").json()["scans_last_24h"] == 1


def test_alert_when_something_gets_worse(as_user, verified_domain, fake_scanner, user):
    _monitor(as_user, verified_domain, "weekly")
    baseline = _run_scheduled(fake_scanner, verified_domain)
    assert baseline.status == "completed" and mail.outbox == []  # the first one is the baseline

    worse = make_report(overrides={"hsts": (Status.FAIL, Severity.MEDIUM), "dns-caa": (Status.WARN, Severity.INFO)})
    scan = _run_scheduled(fake_scanner, verified_domain, worse)
    assert len(mail.outbox) == 1
    message = mail.outbox[0]
    assert message.to == [user.email]
    assert message.subject == "VeriHarden: 1 change needs attention on example.com"
    assert "[MEDIUM] Strict-Transport-Security (HSTS): newly failing" in message.body
    assert "CAA" not in message.body  # informational changes never trigger alerts
    assert f"/scans/{scan.id}" in message.body and f"compare?base={baseline.id}&target={scan.id}" in message.body
    assert "score 100 -> 92" in message.body

    # the same problem again: nothing new to report
    _run_scheduled(fake_scanner, verified_domain, worse)
    assert len(mail.outbox) == 1


def test_worse_severity_alerts_and_alerts_can_be_switched_off(as_user, verified_domain, fake_scanner):
    _monitor(as_user, verified_domain, "weekly")
    _run_scheduled(fake_scanner, verified_domain, make_report(overrides={"tls-certificate-expiry": (Status.WARN, Severity.LOW)}))
    _run_scheduled(fake_scanner, verified_domain, make_report(overrides={"tls-certificate-expiry": (Status.FAIL, Severity.CRITICAL)}))
    assert len(mail.outbox) == 1 and "got worse" in mail.outbox[0].body and "[CRITICAL]" in mail.outbox[0].body

    _monitor(as_user, verified_domain, "weekly", alerts=False)
    _run_scheduled(fake_scanner, verified_domain, make_report(overrides={"hsts": (Status.FAIL, Severity.MEDIUM)}))
    assert len(mail.outbox) == 1


def test_manual_scans_never_send_alerts(as_user, verified_domain, fake_scanner, no_cooldown):
    _monitor(as_user, verified_domain, "weekly")
    as_user.post(f"/domains/{verified_domain.id}/scans")
    run_worker_once()
    fake_scanner.next_report = make_report(overrides={"hsts": (Status.FAIL, Severity.MEDIUM)})
    as_user.post(f"/domains/{verified_domain.id}/scans")
    run_worker_once()
    assert mail.outbox == []


def test_lapsed_ownership_pauses_monitoring(as_user, verified_domain, fake_scanner, fake_dns):
    _monitor(as_user, verified_domain, "weekly")
    fake_dns.txt.clear()
    scan = _run_scheduled(fake_scanner, verified_domain)
    assert scan.status == "failed" and scan.error_code == "ownership_lapsed"
    verified_domain.refresh_from_db()
    assert verified_domain.monitoring_frequency == "off" and verified_domain.next_scheduled_at is None
    assert len(mail.outbox) == 1 and "monitoring paused" in mail.outbox[0].subject
    assert fake_scanner.calls == []


def test_repeated_failures_are_reported_once(as_user, verified_domain, fake_scanner):
    _monitor(as_user, verified_domain, "daily")
    error = AssessmentError("dns_error", "Looking up example.com failed: timeout.")
    _run_scheduled(fake_scanner, verified_domain, error=error)
    _run_scheduled(fake_scanner, verified_domain, error=error)
    assert len(mail.outbox) == 1 and "failed" in mail.outbox[0].subject
    assert "Looking up example.com failed" in mail.outbox[0].body


def test_worker_command_queues_due_scans(as_user, verified_domain, fake_scanner):
    _monitor(as_user, verified_domain, "weekly")
    call_command("run_worker", "--once")
    scan = Scan.objects.get()
    assert scan.trigger == "scheduled" and scan.status == "completed"
    listed = as_user.get(f"/domains/{verified_domain.id}/scans").json()
    assert listed[0]["trigger"] == "scheduled"


def test_other_users_cannot_change_monitoring(verified_domain, other_user):
    attacker = Api(other_user)
    assert _monitor(attacker, verified_domain, "daily").status_code == 404
    verified_domain.refresh_from_db()
    assert verified_domain.monitoring_frequency == "off"
