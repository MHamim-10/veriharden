from datetime import timedelta

import pytest
from django.utils import timezone

from apps.audit.models import AuditLog
from apps.domains.models import Domain, VerificationChallenge
from tests.conftest import Api

pytestmark = pytest.mark.django_db


def test_add_domain_returns_dns_instructions(as_user):
    response = as_user.post("/domains", {"hostname": "WWW.Example.com", "authorization_confirmed": True})
    assert response.status_code == 201
    body = response.json()
    assert body["hostname"] == "www.example.com"
    assert body["status"] == "pending"
    assert body["challenge"]["record_type"] == "TXT"
    assert body["challenge"]["record_name"] == "_veriharden.www.example.com"
    assert body["challenge"]["record_value"].startswith("veriharden-verification=")
    assert AuditLog.objects.filter(action="domain.added").exists()


@pytest.mark.parametrize(
    "hostname",
    ["http://example.com", "example.com/admin", "127.0.0.1", "169.254.169.254", "localhost", "db.internal", "a b.com", ""],
)
def test_rejects_non_hostnames(as_user, hostname):
    response = as_user.post("/domains", {"hostname": hostname, "authorization_confirmed": True})
    assert response.status_code == 422
    assert not Domain.objects.exists()


def test_requires_attestation_and_verified_email(as_user, make_user):
    assert as_user.post("/domains", {"hostname": "example.com", "authorization_confirmed": False}).json()["code"] == "attestation_required"
    unverified = Api(make_user("new@example.com", verified=False))
    response = unverified.post("/domains", {"hostname": "example.com", "authorization_confirmed": True})
    assert response.status_code == 403 and response.json()["code"] == "email_not_verified"


def test_duplicate_domain_rejected(as_user):
    assert as_user.post("/domains", {"hostname": "example.com", "authorization_confirmed": True}).status_code == 201
    assert as_user.post("/domains", {"hostname": "EXAMPLE.com.", "authorization_confirmed": True}).status_code == 409


def test_verification_flow(as_user, fake_dns):
    domain = as_user.post("/domains", {"hostname": "example.com", "authorization_confirmed": True}).json()
    missing = as_user.post(f"/domains/{domain['id']}/verify").json()
    assert missing["verified"] is False and missing["observed_values"] == []

    fake_dns.txt["_veriharden.example.com"] = ["some-other-value", "veriharden-verification=wrong"]
    wrong = as_user.post(f"/domains/{domain['id']}/verify").json()
    assert wrong["verified"] is False and "veriharden-verification=wrong" in wrong["observed_values"]

    fake_dns.txt["_veriharden.example.com"] = ["unrelated", domain["challenge"]["record_value"]]
    ok = as_user.post(f"/domains/{domain['id']}/verify").json()
    assert ok["verified"] is True
    assert ok["domain"]["status"] == "verified"


def test_dns_failure_is_reported_not_treated_as_missing(as_user, fake_dns):
    domain = as_user.post("/domains", {"hostname": "example.com", "authorization_confirmed": True}).json()
    fake_dns.fail = True
    response = as_user.post(f"/domains/{domain['id']}/verify")
    assert response.status_code == 503 and response.json()["code"] == "dns_lookup_failed"


def test_expired_challenge_and_reissue(as_user, fake_dns):
    domain = as_user.post("/domains", {"hostname": "example.com", "authorization_confirmed": True}).json()
    VerificationChallenge.objects.filter(domain_id=domain["id"]).update(expires_at=timezone.now() - timedelta(minutes=1))
    assert as_user.post(f"/domains/{domain['id']}/verify").status_code == 410
    fresh = as_user.post(f"/domains/{domain['id']}/challenge").json()
    assert fresh["challenge"]["record_value"] != domain["challenge"]["record_value"]
    fake_dns.txt["_veriharden.example.com"] = [fresh["challenge"]["record_value"]]
    assert as_user.post(f"/domains/{domain['id']}/verify").json()["verified"] is True


def test_delete_is_soft_and_hides_the_domain(as_user, verified_domain):
    assert as_user.delete(f"/domains/{verified_domain.id}").status_code == 204
    assert as_user.get(f"/domains/{verified_domain.id}").status_code == 404
    assert as_user.get("/domains").json() == []
    assert Domain.objects.filter(pk=verified_domain.pk, deleted_at__isnull=False).exists()
    # the hostname can be added again
    assert as_user.post("/domains", {"hostname": "example.com", "authorization_confirmed": True}).status_code == 201
