"""Read-only share links: creation, public access, expiry, revocation and isolation."""

import hashlib
from datetime import timedelta

import pytest
from django.utils import timezone

from apps.sharing.models import ShareLink
from tests.conftest import Api, make_report, run_worker_once
from veriharden_scanner.results import Severity, Status

pytestmark = pytest.mark.django_db

HSTS_FAIL = {"hsts": (Status.FAIL, Severity.MEDIUM)}


@pytest.fixture
def two_scans(as_user, verified_domain, fake_scanner, no_cooldown):
    fake_scanner.next_report = make_report(overrides=HSTS_FAIL)
    first = as_user.post(f"/domains/{verified_domain.id}/scans").json()["id"]
    run_worker_once()
    fake_scanner.next_report = make_report()
    second = as_user.post(f"/domains/{verified_domain.id}/scans").json()["id"]
    run_worker_once()
    return first, second


def _share(api, domain, **body):
    return api.post("/shares", {"domain_id": str(domain.id), **body})


def test_scan_share_link_is_public_and_read_only(as_user, anonymous, verified_domain, two_scans, user):
    first, _ = two_scans
    created = _share(as_user, verified_domain, kind="scan", scan_id=first, expires_in_days=7, label="For the auditor")
    assert created.status_code == 201, created.content
    body = created.json()
    token = body["token"]
    assert len(token) == 32 and body["path"] == f"/share/{token}" and body["token_hint"] == token[-4:]
    link = ShareLink.objects.get()
    assert link.token_hash == hashlib.sha256(token.encode()).hexdigest()  # only the hash is stored
    assert token not in str(link.__dict__)
    assert link.expires_at - link.created_at == timedelta(days=7)

    shared = anonymous.get(f"/shared/{token}")
    assert shared.status_code == 200, shared.content
    assert shared["Cache-Control"] == "no-store" and "noindex" in shared["X-Robots-Tag"]
    assert shared["Referrer-Policy"] == "no-referrer"
    data = shared.json()
    assert data["kind"] == "scan" and data["hostname"] == "example.com"
    assert data["scan"]["score"] == 92 and "id" not in data["scan"] and "domain_id" not in data["scan"]
    hsts = next(r for r in data["results"] if r["check_id"] == "hsts")
    assert hsts["status"] == "fail" and hsts["remediation"]["fix_summary"]
    assert data["comparison"] is None
    content = shared.content.decode()
    assert user.email not in content and "For the auditor" not in content  # owner details stay private
    assert str(verified_domain.id) not in content

    pdf = anonymous.get(f"/shared/{token}/report.pdf")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF") and "noindex" in pdf["X-Robots-Tag"]

    link.refresh_from_db()
    assert link.view_count == 1 and link.last_viewed_at is not None  # the PDF is not counted as a view
    listed = as_user.get("/shares", {"domain_id": str(verified_domain.id)}).json()
    assert [item["id"] for item in listed] == [str(link.id)]
    assert "token" not in listed[0] and listed[0]["active"] and listed[0]["view_count"] == 1


def test_comparison_share(as_user, anonymous, verified_domain, two_scans):
    first, second = two_scans
    # given newest-first, still compared older -> newer
    created = _share(as_user, verified_domain, kind="comparison", base_id=second, target_id=first)
    assert created.status_code == 201, created.content
    data = anonymous.get(f"/shared/{created.json()['token']}").json()
    assert data["kind"] == "comparison" and data["results"] is None and data["scan"] is None
    comparison = data["comparison"]
    assert comparison["summary"]["resolved"] == 1 and comparison["score_delta"] == 8
    assert comparison["base"]["score"] == 92 and comparison["target"]["score"] == 100
    assert "id" not in comparison["base"]
    assert anonymous.get(f"/shared/{created.json()['token']}/report.pdf").content.startswith(b"%PDF")


def test_revoked_expired_unknown_and_deleted_links_all_return_404(as_user, anonymous, verified_domain, two_scans):
    first, _ = two_scans
    tokens = [_share(as_user, verified_domain, kind="scan", scan_id=first).json() for _ in range(3)]
    revoked, expired, deleted = tokens

    assert as_user.delete(f"/shares/{revoked['id']}").status_code == 204
    assert as_user.delete(f"/shares/{revoked['id']}").status_code == 204  # idempotent
    ShareLink.objects.filter(pk=expired["id"]).update(expires_at=timezone.now() - timedelta(seconds=1))

    for token in (revoked["token"], expired["token"], "A" * 32, "short", "../../etc/passwd", "%00" * 11):
        response = anonymous.get(f"/shared/{token}")
        assert response.status_code == 404, token
        assert anonymous.get(f"/shared/{token}/report.pdf").status_code == 404

    assert anonymous.get(f"/shared/{deleted['token']}").status_code == 200
    as_user.delete(f"/domains/{verified_domain.id}")
    assert anonymous.get(f"/shared/{deleted['token']}").status_code == 404
    bodies = {anonymous.get(f"/shared/{t}").json()["detail"] for t in (revoked["token"], expired["token"], "A" * 32)}
    assert len(bodies) == 1  # no way to tell why a link does not work


def test_only_completed_scans_of_your_domain_can_be_shared(as_user, verified_domain, fake_scanner):
    queued = as_user.post(f"/domains/{verified_domain.id}/scans").json()["id"]
    assert _share(as_user, verified_domain, kind="scan", scan_id=queued).status_code == 404
    assert _share(as_user, verified_domain, kind="scan").status_code == 422
    assert _share(as_user, verified_domain, kind="comparison", base_id=queued, target_id=queued).status_code == 422
    run_worker_once()
    assert _share(as_user, verified_domain, kind="scan", scan_id=queued, expires_in_days=5).status_code == 422
    assert _share(as_user, verified_domain, kind="report", scan_id=queued).status_code == 422
    assert _share(as_user, verified_domain, kind="scan", scan_id=queued, extra="x").status_code == 422


def test_active_link_limit(as_user, verified_domain, two_scans):
    first, _ = two_scans
    for _ in range(20):
        assert _share(as_user, verified_domain, kind="scan", scan_id=first).status_code == 201
    assert _share(as_user, verified_domain, kind="scan", scan_id=first).json()["code"] == "share_limit"


def test_other_users_cannot_share_list_or_revoke(as_user, verified_domain, two_scans, other_user, anonymous):
    first, _ = two_scans
    link = _share(as_user, verified_domain, kind="scan", scan_id=first).json()
    attacker = Api(other_user)
    assert _share(attacker, verified_domain, kind="scan", scan_id=first).status_code == 404
    assert attacker.get("/shares", {"domain_id": str(verified_domain.id)}).status_code == 404
    assert attacker.get("/shares").json() == []
    assert attacker.delete(f"/shares/{link['id']}").status_code == 404
    assert anonymous.post("/shares", {"domain_id": str(verified_domain.id), "kind": "scan", "scan_id": first}).status_code == 401
    assert anonymous.get("/shares").status_code == 401
    assert ShareLink.objects.get().revoked_at is None
