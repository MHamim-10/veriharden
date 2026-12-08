"""Every endpoint that takes an id must refuse another user's resource with 404."""

import pytest

from apps.scans.models import FindingState
from tests.conftest import Api, make_report, run_worker_once
from veriharden_scanner.results import Severity, Status

pytestmark = pytest.mark.django_db


@pytest.fixture
def victim_data(as_user, verified_domain, fake_scanner):
    fake_scanner.next_report = make_report(overrides={"hsts": (Status.FAIL, Severity.MEDIUM)})
    scan_id = as_user.post(f"/domains/{verified_domain.id}/scans").json()["id"]
    run_worker_once()
    fingerprint = FindingState.objects.get(domain=verified_domain, check_id="hsts").fingerprint
    return {"domain": str(verified_domain.id), "scan": scan_id, "fingerprint": fingerprint}


def test_other_users_cannot_reach_anything(victim_data, other_user):
    attacker = Api(other_user)
    d, s, f = victim_data["domain"], victim_data["scan"], victim_data["fingerprint"]
    attempts = [
        ("get", f"/domains/{d}", None),
        ("delete", f"/domains/{d}", None),
        ("post", f"/domains/{d}/challenge", None),
        ("post", f"/domains/{d}/verify", None),
        ("get", f"/domains/{d}/scans", None),
        ("post", f"/domains/{d}/scans", None),
        ("get", f"/domains/{d}/findings", None),
        ("patch", f"/domains/{d}/findings/{f}", {"state": "accepted_risk", "note": "x"}),
        ("get", f"/domains/{d}/compare?base={s}&target={s}", None),
        ("get", f"/scans/{s}", None),
        ("get", f"/scans/{s}/results", None),
        ("get", f"/scans/{s}/report.pdf", None),
    ]
    for method, path, body in attempts:
        if method in ("post", "patch"):
            response = getattr(attacker, method)(path, body)
        else:
            response = getattr(attacker, method)(path)
        assert response.status_code == 404, (method, path, response.status_code)

    assert attacker.get("/domains").json() == []
    dashboard = attacker.get("/dashboard").json()
    assert dashboard["domains_total"] == 0 and dashboard["recent_scans"] == []
    # nothing changed for the owner
    assert FindingState.objects.get(fingerprint=f).state == "open"


def test_anonymous_users_get_401_everywhere(victim_data, anonymous):
    d, s = victim_data["domain"], victim_data["scan"]
    for path in (f"/domains/{d}", f"/scans/{s}", f"/scans/{s}/results", "/dashboard", "/checks", "/remediation/hsts"):
        assert anonymous.get(path).status_code == 401, path
