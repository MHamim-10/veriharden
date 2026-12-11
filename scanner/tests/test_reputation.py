"""Reputation lookups (Safe Browsing, VirusTotal, URLhaus) with a fake transport."""

import json

import pytest
from reputation_fakes import FakeServices

from veriharden_scanner.catalog import CHECKS, result
from veriharden_scanner.checks import reputation
from veriharden_scanner.net.context import Deadline
from veriharden_scanner.reputation import ReputationConfig
from veriharden_scanner.results import Category, Severity, Status
from veriharden_scanner.scoring import calculate_score

HOST = "shop.example.com"
KEYS = ReputationConfig(safe_browsing_key="sb-secret", virustotal_key="vt-secret", urlhaus_key="uh-secret")


def run(fake, config=KEYS):
    return {r.check_id: r for r in reputation.evaluate(HOST, config, Deadline(30), fake)}


def test_clean_site_passes_and_requests_are_built_correctly():
    fake = FakeServices()
    results = run(fake)
    assert {k: r.status for k, r in results.items()} == dict.fromkeys(reputation.CHECK_IDS, Status.PASS)
    assert "Advisory provided by Google" in results["rep-safe-browsing"].summary
    assert "None of the 92 security vendors" in results["rep-virustotal"].summary

    sb, vt, uh = fake.calls
    assert sb[0] == "POST" and sb[1].endswith("threatMatches:find?key=sb-secret")
    body = json.loads(sb[3])
    assert body["threatInfo"]["threatEntries"] == [{"url": f"http://{HOST}/"}, {"url": f"https://{HOST}/"}]
    assert vt[0] == "GET" and vt[1] == f"https://www.virustotal.com/api/v3/domains/{HOST}" and vt[2]["x-apikey"] == "vt-secret"
    assert uh[1] == "https://urlhaus-api.abuse.ch/v1/host/" and uh[2]["Auth-Key"] == "uh-secret" and uh[3] == f"host={HOST}".encode()


def test_not_configured_services_are_skipped_without_requests():
    fake = FakeServices()
    results = run(fake, ReputationConfig())
    assert all(r.status == Status.NOT_APPLICABLE and "not configured" in r.summary for r in results.values())
    assert fake.calls == []


def test_safe_browsing_listing_is_critical():
    matches = {"matches": [{"threatType": "SOCIAL_ENGINEERING", "platformType": "ANY_PLATFORM", "threat": {"url": f"https://{HOST}/"}}]}
    check = run(FakeServices(safe_browsing=matches))["rep-safe-browsing"]
    assert check.status == Status.FAIL and check.severity == Severity.CRITICAL
    assert "phishing" in check.summary and check.evidence["matches"][0]["url"] == f"https://{HOST}/"


@pytest.mark.parametrize(
    ("stats", "status", "severity"),
    [
        ({"malicious": 3, "suspicious": 0, "harmless": 50}, Status.FAIL, Severity.HIGH),
        ({"malicious": 1, "suspicious": 0, "harmless": 50}, Status.WARN, Severity.MEDIUM),
        ({"malicious": 0, "suspicious": 2, "harmless": 50}, Status.WARN, Severity.MEDIUM),
    ],
)
def test_virustotal_verdicts(stats, status, severity):
    vt = {
        "data": {
            "attributes": {
                "last_analysis_stats": stats,
                "last_analysis_results": {
                    "Vendor One": {"category": "malicious", "result": "phishing"},
                    "Vendor Two": {"category": "harmless", "result": "clean"},
                },
            }
        }
    }
    check = run(FakeServices(virustotal=vt))["rep-virustotal"]
    assert check.status == status and check.severity == severity
    assert check.evidence["flagged_by"] == [{"vendor": "Vendor One", "category": "malicious", "result": "phishing"}]
    assert check.evidence["report"] == f"https://www.virustotal.com/gui/domain/{HOST}"


def test_virustotal_unknown_domain_is_not_applicable():
    check = run(FakeServices(statuses={"virustotal": 404}, virustotal={"error": {"code": "NotFoundError"}}))["rep-virustotal"]
    assert check.status == Status.NOT_APPLICABLE and "no record" in check.summary


@pytest.mark.parametrize(
    ("urlhaus", "status", "severity"),
    [
        ({"query_status": "ok", "url_count": "2", "urls": [{"url": f"http://{HOST}/x.exe", "url_status": "online", "threat": "malware_download"}, {"url": f"http://{HOST}/y", "url_status": "offline"}], "blacklists": {"spamhaus_dbl": "not listed", "surbl": "not listed"}}, Status.FAIL, Severity.CRITICAL),
        ({"query_status": "ok", "url_count": "1", "urls": [{"url": f"http://{HOST}/old.exe", "url_status": "offline"}], "blacklists": {"spamhaus_dbl": "not listed", "surbl": "not listed"}}, Status.WARN, Severity.INFO),
        ({"query_status": "ok", "url_count": "0", "urls": [], "blacklists": {"spamhaus_dbl": "abused_legit_malware", "surbl": "not listed"}}, Status.FAIL, Severity.HIGH),
    ],
)
def test_urlhaus_verdicts(urlhaus, status, severity):
    check = run(FakeServices(urlhaus=urlhaus))["rep-urlhaus"]
    assert check.status == status and check.severity == severity
    for item in check.evidence["recent_urls"]:
        assert item["url"].startswith("hxxp")  # defanged, never a live link


@pytest.mark.parametrize(
    ("kwargs", "phrase"),
    [
        ({"statuses": {"safebrowsing": 403, "virustotal": 401, "urlhaus": 401}}, "rejected the API key"),
        ({"statuses": {"safebrowsing": 429, "virustotal": 429, "urlhaus": 429}}, "rate limit"),
        ({"fail": {"safebrowsing", "virustotal", "urlhaus"}}, "could not be reached"),
    ],
)
def test_service_problems_are_errors_and_never_leak_keys(kwargs, phrase):
    results = run(FakeServices(**kwargs))
    for check in results.values():
        assert check.status == Status.ERROR and phrase in check.summary
        assert "secret" not in repr(check.to_dict())


def test_urlhaus_bad_auth_key_status():
    check = run(FakeServices(urlhaus={"query_status": "unknown_auth_key"}))["rep-urlhaus"]
    assert check.status == Status.ERROR and "Auth-Key" in check.summary


def test_reputation_never_changes_the_score():
    flagged = [
        result("rep-safe-browsing", Status.FAIL, "listed", severity=Severity.CRITICAL),
        result("rep-virustotal", Status.ERROR, "rate limited"),
        result("rep-urlhaus", Status.FAIL, "online malware", severity=Severity.CRITICAL),
    ]
    score = calculate_score(flagged)
    assert score.score == 100 and score.complete
    assert all(CHECKS[c].category == Category.REPUTATION and not CHECKS[c].scored for c in reputation.CHECK_IDS)


def test_out_of_time_lookups_are_errors():
    results = {r.check_id: r for r in reputation.evaluate(HOST, KEYS, Deadline(0.1), FakeServices())}
    assert all(r.status == Status.ERROR and "ran out of time" in r.summary for r in results.values())


# --- the real HTTP transport (urlopen replaced, no network) ----------------------------


class _FakeResponse:
    def __init__(self, size, status=200):
        self.size, self.status = size, status

    def read(self, limit):
        return b"x" * min(self.size, limit)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_transport_refuses_plain_http(monkeypatch):
    from veriharden_scanner import reputation as rep

    monkeypatch.setattr(rep.urllib.request, "urlopen", lambda *a, **k: pytest.fail("must not connect"))
    with pytest.raises(rep.ReputationError, match="non-HTTPS"):
        rep.urllib_transport("GET", "http://www.virustotal.com/api/v3/domains/x", {}, None, 5)


def test_transport_caps_response_size(monkeypatch):
    from veriharden_scanner import reputation as rep

    monkeypatch.setattr(rep.urllib.request, "urlopen", lambda *a, **k: _FakeResponse(rep.MAX_RESPONSE_BYTES + 10))
    with pytest.raises(rep.ReputationError, match="too large"):
        rep.urllib_transport("GET", "https://www.virustotal.com/api/v3/domains/x", {}, None, 5)
    monkeypatch.setattr(rep.urllib.request, "urlopen", lambda *a, **k: _FakeResponse(100))
    assert rep.urllib_transport("GET", "https://www.virustotal.com/api/v3/domains/x", {}, None, 5).status == 200


def test_transport_errors_do_not_echo_the_url_or_key(monkeypatch):
    from veriharden_scanner import reputation as rep

    def refuse(request, timeout):
        assert request.get_header("X-apikey") == "vt-secret" and timeout == 5
        raise rep.urllib.error.URLError("connection refused")

    monkeypatch.setattr(rep.urllib.request, "urlopen", refuse)
    with pytest.raises(rep.ReputationError) as info:
        rep.urllib_transport("GET", "https://safebrowsing.googleapis.com/v4/threatMatches:find?key=sb-secret", {"x-apikey": "vt-secret"}, None, 5)
    assert "secret" not in str(info.value) and "googleapis" not in str(info.value)
