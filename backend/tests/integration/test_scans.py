import pytest
from django.core.management import call_command

from apps.core.models import ImmutableRecordError
from apps.domains.models import Domain
from apps.scans.models import CheckResult, FindingState, Scan
from tests.conftest import make_report, run_worker_once
from veriharden_scanner import AssessmentError
from veriharden_scanner.results import Severity, Status

pytestmark = pytest.mark.django_db

HSTS_FAIL = {"hsts": (Status.FAIL, Severity.MEDIUM), "csp": (Status.WARN, Severity.LOW)}


def _start(api, domain):
    response = api.post(f"/domains/{domain.id}/scans")
    assert response.status_code == 202, response.content
    return response.json()["id"]


def test_unverified_domain_cannot_be_scanned(as_user):
    domain = as_user.post("/domains", {"hostname": "example.com", "authorization_confirmed": True}).json()
    response = as_user.post(f"/domains/{domain['id']}/scans")
    assert response.status_code == 409 and response.json()["code"] == "domain_not_verified"


def test_scan_runs_and_stores_evidence(as_user, verified_domain, fake_scanner):
    fake_scanner.next_report = make_report(overrides=HSTS_FAIL)
    scan_id = _start(as_user, verified_domain)
    assert as_user.get(f"/scans/{scan_id}").json()["status"] == "queued"
    call_command("run_worker", "--once")

    detail = as_user.get(f"/scans/{scan_id}").json()
    assert detail["status"] == "completed"
    assert detail["score"] == 91  # 100 - 8 (medium fail) - 1.5 (low warn) = 90.5, rounded half up
    assert detail["findings_by_severity"]["medium"] == 1
    assert "not a measure of overall website security" in detail["scope_statement"]
    assert detail["resolved_ips"]["a"] == ["93.184.215.14"]

    results = as_user.get(f"/scans/{scan_id}/results").json()
    assert len(results) == len(make_report().results)
    hsts = next(r for r in results if r["check_id"] == "hsts")
    assert hsts["status"] == "fail" and hsts["evidence"]["check"] == "hsts"
    assert hsts["remediation"]["snippets"]["nginx"].startswith("# In the HTTPS server block")
    failing = as_user.get(f"/scans/{scan_id}/results", {"status": "fail"}).json()
    assert [r["check_id"] for r in failing] == ["hsts"]


def test_remediation_proof_lifecycle(as_user, verified_domain, fake_scanner, no_cooldown):
    fake_scanner.next_report = make_report(overrides=HSTS_FAIL)
    first = _start(as_user, verified_domain)
    run_worker_once()
    hsts_state = FindingState.objects.get(domain=verified_domain, check_id="hsts")
    assert hsts_state.state == "open"

    # An error proves nothing: still open.
    fake_scanner.next_report = make_report(overrides={"hsts": (Status.ERROR, Severity.INFO)})
    _start(as_user, verified_domain)
    run_worker_once()
    hsts_state.refresh_from_db()
    assert hsts_state.state == "open"

    # A pass on a later scan resolves it, and records which scan proved it.
    fake_scanner.next_report = make_report()
    fixed = _start(as_user, verified_domain)
    run_worker_once()
    hsts_state.refresh_from_db()
    assert hsts_state.state == "resolved"
    assert str(hsts_state.resolved_by_scan_id) == fixed

    comparison = as_user.get(f"/domains/{verified_domain.id}/compare", {"base": first, "target": fixed}).json()
    changes = {e["check_id"]: e["change"] for e in comparison["entries"]}
    assert changes["hsts"] == "resolved" and changes["csp"] == "resolved"
    assert comparison["score_delta"] == 9  # 91 -> 100
    # order of the two ids does not matter: always older -> newer
    swapped = as_user.get(f"/domains/{verified_domain.id}/compare", {"base": fixed, "target": first}).json()
    assert swapped["base"]["id"] == first

    # It comes back: reopened.
    fake_scanner.next_report = make_report(overrides=HSTS_FAIL)
    _start(as_user, verified_domain)
    run_worker_once()
    hsts_state.refresh_from_db()
    assert hsts_state.state == "reopened" and hsts_state.resolved_by_scan_id is None

    findings = as_user.get(f"/domains/{verified_domain.id}/findings").json()
    assert {f["check_id"]: f["state"] for f in findings}["hsts"] == "reopened"


def test_accept_risk_requires_a_note_and_cannot_fake_resolution(as_user, verified_domain, fake_scanner):
    fake_scanner.next_report = make_report(overrides=HSTS_FAIL)
    _start(as_user, verified_domain)
    run_worker_once()
    fingerprint = FindingState.objects.get(domain=verified_domain, check_id="csp").fingerprint
    path = f"/domains/{verified_domain.id}/findings/{fingerprint}"
    assert as_user.patch(path, {"state": "accepted_risk"}).json()["code"] == "note_required"
    assert as_user.patch(path, {"state": "resolved", "note": "trust me"}).status_code == 422
    accepted = as_user.patch(path, {"state": "accepted_risk", "note": "Third-party widget needs inline scripts"})
    assert accepted.status_code == 200 and accepted.json()["state"] == "accepted_risk"
    assert as_user.patch(path, {"state": "open"}).json()["state"] == "open"


def test_ownership_is_rechecked_before_every_scan(as_user, verified_domain, fake_scanner, fake_dns):
    scan_id = _start(as_user, verified_domain)
    fake_dns.txt.clear()  # the TXT record was removed (or the domain changed hands)
    run_worker_once()
    detail = as_user.get(f"/scans/{scan_id}").json()
    assert detail["status"] == "failed" and detail["error_code"] == "ownership_lapsed"
    assert fake_scanner.calls == []  # the target was never contacted
    verified_domain.refresh_from_db()
    assert verified_domain.status == Domain.Status.LAPSED
    assert as_user.post(f"/domains/{verified_domain.id}/scans").json()["code"] == "domain_not_verified"


def test_scanner_refusals_are_recorded(as_user, verified_domain, fake_scanner):
    fake_scanner.next_error = AssessmentError("blocked_address", "example.com resolves to 10.0.0.5, which is not public.", {"address": "10.0.0.5"})
    scan_id = _start(as_user, verified_domain)
    run_worker_once()
    detail = as_user.get(f"/scans/{scan_id}").json()
    assert detail["status"] == "failed" and detail["error_code"] == "blocked_address"
    assert as_user.get(f"/scans/{scan_id}/report.pdf").status_code == 409


def test_limits_cooldown_and_single_active_scan(as_user, verified_domain, fake_scanner, settings):
    _start(as_user, verified_domain)
    assert as_user.post(f"/domains/{verified_domain.id}/scans").json()["code"] == "scan_in_progress"
    run_worker_once()
    cooldown = as_user.post(f"/domains/{verified_domain.id}/scans")
    assert cooldown.status_code == 429 and cooldown.json()["code"] == "scan_cooldown"
    settings.VERIHARDEN = {**settings.VERIHARDEN, "SCAN_COOLDOWN_SECONDS": 0, "SCANS_PER_USER_PER_DAY": 1}
    assert as_user.post(f"/domains/{verified_domain.id}/scans").json()["code"] == "daily_limit"


def test_pdf_reports(as_user, verified_domain, fake_scanner, no_cooldown):
    fake_scanner.next_report = make_report(overrides=HSTS_FAIL)
    first = _start(as_user, verified_domain)
    run_worker_once()
    fake_scanner.next_report = make_report()
    second = _start(as_user, verified_domain)
    run_worker_once()

    report = as_user.get(f"/scans/{first}/report.pdf")
    assert report.status_code == 200 and report["Content-Type"] == "application/pdf"
    assert report.content.startswith(b"%PDF")
    assert "attachment" in report["Content-Disposition"]
    proof = as_user.get(f"/domains/{verified_domain.id}/compare/report.pdf", {"base": first, "target": second})
    assert proof.status_code == 200 and proof.content.startswith(b"%PDF")


def test_check_results_are_immutable(as_user, verified_domain, fake_scanner):
    _start(as_user, verified_domain)
    run_worker_once()
    row = CheckResult.objects.first()
    row.summary = "tampered"
    with pytest.raises(ImmutableRecordError):
        row.save()


def test_dashboard(as_user, verified_domain, fake_scanner):
    fake_scanner.next_report = make_report(overrides=HSTS_FAIL)
    _start(as_user, verified_domain)
    run_worker_once()
    body = as_user.get("/dashboard").json()
    assert body["domains_total"] == 1 and body["domains_verified"] == 1
    assert body["open_findings"]["medium"] == 1 and body["open_findings"]["low"] == 1
    assert body["average_score"] == Scan.objects.get().score
    assert len(body["recent_scans"]) == 1 and len(body["score_history"]) == 1
