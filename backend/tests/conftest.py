from __future__ import annotations

from datetime import datetime, timezone

import pytest
from django.test import Client
from django.utils import timezone as dj_timezone

from apps.accounts.models import User
from apps.domains import services as domain_services
from apps.scans import services as scan_services
from veriharden_scanner.catalog import CHECKS, result
from veriharden_scanner.engine import AssessmentReport
from veriharden_scanner.net.dns import DnsAnswer, DnsTimeout, NXDomain, ResolvedAddresses
from veriharden_scanner.results import Severity, Status
from veriharden_scanner.scoring import calculate_score

PASSWORD = "Correct-Horse-Battery-9!"


class FakeResolver:
    """TXT lookups for ownership verification. No real DNS in tests."""

    def __init__(self):
        self.txt: dict[str, list[str]] = {}
        self.fail = False

    def query(self, name, rdtype, *, timeout, want_dnssec=False):
        if self.fail:
            raise DnsTimeout(name)
        if rdtype == "TXT" and name in self.txt:
            return DnsAnswer(tuple(self.txt[name]))
        raise NXDomain(name)


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch):
    resolver = FakeResolver()
    monkeypatch.setattr(domain_services, "get_resolver", lambda: resolver)
    return resolver


class Api:
    """Small JSON client for /api/v1."""

    def __init__(self, user=None, **client_kwargs):
        self.client = Client(**client_kwargs)
        if user is not None:
            self.client.force_login(user)

    def get(self, path, params=None, **extra):
        return self.client.get(f"/api/v1{path}", params or {}, **extra)

    def post(self, path, data=None, **extra):
        return self.client.post(f"/api/v1{path}", data if data is not None else {}, content_type="application/json", **extra)

    def put(self, path, data=None, **extra):
        return self.client.put(f"/api/v1{path}", data if data is not None else {}, content_type="application/json", **extra)

    def patch(self, path, data=None, **extra):
        return self.client.patch(f"/api/v1{path}", data if data is not None else {}, content_type="application/json", **extra)

    def delete(self, path, **extra):
        return self.client.delete(f"/api/v1{path}", **extra)


@pytest.fixture
def make_user(db):
    def make(email="alice@example.com", verified=True, password=PASSWORD):
        return User.objects.create_user(
            email=email, password=password, email_verified_at=dj_timezone.now() if verified else None
        )

    return make


@pytest.fixture
def user(make_user):
    return make_user()


@pytest.fixture
def other_user(make_user):
    return make_user("mallory@example.com")


@pytest.fixture
def as_user(user):
    return Api(user)


@pytest.fixture
def anonymous(db):
    return Api()


@pytest.fixture
def verified_domain(user, fake_dns):
    domain = domain_services.create_domain(user, "example.com", True)
    challenge = domain_services.latest_challenge(domain)
    fake_dns.txt["_veriharden.example.com"] = [domain_services.challenge_value(challenge)]
    assert domain_services.verify_domain(domain).verified
    domain.refresh_from_db()
    return domain


@pytest.fixture
def no_cooldown(settings):
    settings.VERIHARDEN = {**settings.VERIHARDEN, "SCAN_COOLDOWN_SECONDS": 0}


def make_report(hostname="example.com", overrides=None):
    """A synthetic assessment: every check passes unless overridden with (status, severity)."""
    overrides = overrides or {}
    results = []
    for check_id in CHECKS:
        status, severity = overrides.get(check_id, (Status.PASS, Severity.INFO))
        results.append(result(check_id, status, f"{check_id} is {status}", severity=severity, evidence={"check": check_id, "header": "<b>untrusted</b>"}))
    now = datetime.now(timezone.utc)
    return AssessmentReport(
        hostname=hostname,
        started_at=now,
        completed_at=now,
        addresses=ResolvedAddresses(("93.184.215.14",), ()),
        results=tuple(results),
        score=calculate_score(results),
    )


@pytest.fixture
def fake_scanner(monkeypatch):
    """Replace the network scanner. Set .next_report or .next_error before running the worker."""

    class Fake:
        next_report = None
        next_error = None
        calls: list[str] = []

        def __call__(self, hostname, ctx):
            self.calls.append(hostname)
            if self.next_error is not None:
                raise self.next_error
            return self.next_report or make_report(hostname)

    fake = Fake()
    fake.calls = []
    monkeypatch.setattr(scan_services, "run_assessment", fake)
    monkeypatch.setattr(scan_services, "get_scan_context", lambda: None)
    return fake


def run_worker_once():
    while (scan := scan_services.claim_next_scan()) is not None:
        scan_services.execute_scan(scan)
