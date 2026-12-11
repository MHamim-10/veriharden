"""Reputation lookups in the backend: configuration, scoring and alerts."""

from datetime import timedelta

import pytest
from django.core import mail
from django.utils import timezone

from apps.scans import monitoring
from apps.scans.models import FindingState
from apps.scans.services import get_scan_context, reputation_config
from tests.conftest import make_report, run_worker_once
from veriharden_scanner.results import Severity, Status

pytestmark = pytest.mark.django_db


def test_keys_come_from_settings(settings):
    settings.REPUTATION_KEYS = {"SAFE_BROWSING": "a", "VIRUSTOTAL": "b", "URLHAUS": ""}
    config = reputation_config()
    assert (config.safe_browsing_key, config.virustotal_key, config.urlhaus_key) == ("a", "b", "")
    assert get_scan_context().reputation == config


def test_reputation_findings_are_tracked_but_never_scored(as_user, verified_domain, fake_scanner, no_cooldown):
    fake_scanner.next_report = make_report(overrides={"rep-safe-browsing": (Status.FAIL, Severity.CRITICAL)})
    listed = as_user.post(f"/domains/{verified_domain.id}/scans").json()["id"]
    run_worker_once()
    detail = as_user.get(f"/scans/{listed}").json()
    assert detail["score"] == 100 and detail["score_complete"]
    assert detail["findings_by_severity"]["critical"] == 1
    state = FindingState.objects.get(domain=verified_domain, check_id="rep-safe-browsing")
    assert state.state == "open"
    pdf = as_user.get(f"/scans/{listed}/report.pdf")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")

    fake_scanner.next_report = make_report()  # delisted
    cleared = as_user.post(f"/domains/{verified_domain.id}/scans").json()["id"]
    run_worker_once()
    state.refresh_from_db()
    assert state.state == "resolved" and str(state.resolved_by_scan_id) == cleared
    comparison = as_user.get(f"/domains/{verified_domain.id}/compare", {"base": listed, "target": cleared}).json()
    assert {e["check_id"]: e["change"] for e in comparison["entries"]}["rep-safe-browsing"] == "resolved"


def test_a_new_blocklisting_triggers_a_monitoring_alert(as_user, verified_domain, fake_scanner):
    as_user.put(f"/domains/{verified_domain.id}/monitoring", {"frequency": "daily", "alerts": True})
    for report in (make_report(), make_report(overrides={"rep-urlhaus": (Status.FAIL, Severity.CRITICAL)})):
        type(verified_domain).objects.filter(pk=verified_domain.pk).update(next_scheduled_at=timezone.now() - timedelta(minutes=1))
        fake_scanner.next_report = report
        assert monitoring.enqueue_due_scans() == 1
        run_worker_once()
    assert len(mail.outbox) == 1
    assert "[CRITICAL] URLhaus malware URLs (abuse.ch): newly failing" in mail.outbox[0].body
