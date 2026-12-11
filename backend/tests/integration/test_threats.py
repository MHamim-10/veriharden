"""Threat watch: feed parsing, refreshing, the public overview and matching to your sites."""

import json
from datetime import timedelta

import pytest
from django.utils import timezone

from apps.threats import feeds, services
from apps.threats.models import FeedSnapshot
from tests.conftest import make_report, run_worker_once
from veriharden_scanner.catalog import result
from veriharden_scanner.results import Severity, Status

pytestmark = pytest.mark.django_db

RSS = b"""<?xml version="1.0"?>
<rss version="2.0"><channel><title>News</title>
<item><title>Older story</title><link>https://news.example/a</link><pubDate>Tue, 08 Dec 2026 10:00:00 -0500</pubDate><description>body text</description></item>
<item><title>  Newer   story </title><link>https://news.example/b</link><pubDate>Thu, 10 Dec 2026 07:15:11 -0500</pubDate></item>
<item><title>Bad link</title><link>javascript:alert(1)</link></item>
</channel></rss>"""

ATOM = b"""<?xml version="1.0"?>
<feed xmlns="http://www.w3.org/2005/Atom"><title>Atom</title>
<entry><title>Atom entry</title><link rel="alternate" href="https://atom.example/1"/><updated>2026-12-09T12:00:00Z</updated></entry>
</feed>"""

BOMB = b"""<?xml version="1.0"?>
<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]>
<rss><channel><item><title>&lol2;</title><link>https://x.example/</link></item></channel></rss>"""

XXE = b"""<?xml version="1.0"?>
<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>
<rss><channel><item><title>&x;</title><link>https://x.example/</link></item></channel></rss>"""


def kev_catalog(entries):
    return json.dumps({"catalogVersion": "2026.12.10", "dateReleased": "2026-12-10T15:00:00Z", "vulnerabilities": entries}).encode()


KEV = kev_catalog(
    [
        {"cveID": "CVE-2021-41773", "vendorProject": "Apache", "product": "HTTP Server", "vulnerabilityName": "Apache HTTP Server Path Traversal", "dateAdded": "2021-11-03", "dueDate": "2021-11-17", "knownRansomwareCampaignUse": "Known", "shortDescription": "Path traversal.", "requiredAction": "Apply updates."},
        {"cveID": "CVE-2026-0001", "vendorProject": "Example", "product": "Router", "vulnerabilityName": "Example Router RCE", "dateAdded": "2026-12-09", "dueDate": "2026-12-30", "knownRansomwareCampaignUse": "Unknown", "shortDescription": "RCE.", "requiredAction": "Apply updates."},
        {"cveID": "CVE-2019-0211", "vendorProject": "Apache", "product": "HTTP Server", "vulnerabilityName": "Apache HTTP Server Privilege Escalation", "dateAdded": "2021-11-03", "knownRansomwareCampaignUse": "Unknown"},
        {"cveID": "CVE-2016-10033", "vendorProject": "PHPMailer", "product": "PHPMailer", "vulnerabilityName": "PHPMailer Command Injection", "dateAdded": "2025-07-07", "knownRansomwareCampaignUse": "Unknown"},
        {"cveID": "not-a-cve"},
    ]
)


def test_parse_rss_keeps_only_titles_links_and_dates():
    items = feeds.parse_news(RSS)
    assert [i["title"] for i in items] == ["Newer story", "Older story"]
    assert items[0] == {"title": "Newer story", "link": "https://news.example/b", "published": "2026-12-10T12:15:11+00:00"}
    assert all("body" not in json.dumps(i) for i in items)  # article text is never stored


def test_parse_atom():
    assert feeds.parse_news(ATOM) == [{"title": "Atom entry", "link": "https://atom.example/1", "published": "2026-12-09T12:00:00+00:00"}]


@pytest.mark.parametrize("payload", [BOMB, XXE, b"<not xml", b""])
def test_hostile_or_broken_xml_is_rejected(payload):
    with pytest.raises(feeds.FeedError):
        feeds.parse_news(payload)


def test_parse_kev():
    recent, extra = feeds.parse_kev(KEV)
    assert [r["cve"] for r in recent] == ["CVE-2026-0001", "CVE-2016-10033", "CVE-2021-41773", "CVE-2019-0211"]
    by_cve = {r["cve"]: r for r in recent}
    assert by_cve["CVE-2021-41773"]["ransomware"] is True and by_cve["CVE-2026-0001"]["ransomware"] is False
    assert extra["total"] == 4 and extra["catalog_version"] == "2026.12.10" and len(extra["index"]) == 4
    with pytest.raises(feeds.FeedError):
        feeds.parse_kev(b'{"vulnerabilities": "nope"}')


def test_fetch_refuses_plain_http():
    with pytest.raises(feeds.FeedError):
        feeds.fetch("http://example.com/feed")


@pytest.fixture
def fake_fetch(monkeypatch):
    responses = {}
    calls = []

    def fetch(url, **kwargs):
        calls.append(url)
        value = responses.get(url)
        if isinstance(value, Exception) or value is None:
            raise value or feeds.FeedError("HTTP 404")
        return value

    monkeypatch.setattr(feeds, "fetch", fetch)
    fetch.responses, fetch.calls = responses, calls
    return fetch


def configure(settings):
    settings.THREAT_FEEDS = [
        {"id": "kev", "kind": "kev", "name": "KEV", "home": "https://kev.example/", "urls": ["https://primary.example/kev.json", "https://fallback.example/kev.json"]},
        {"id": "adv", "kind": "rss", "section": "advisories", "name": "Advisories", "home": "https://adv.example/", "urls": ["https://adv.example/all.xml"]},
        {"id": "news", "kind": "rss", "name": "News", "home": "https://news.example/", "urls": ["https://news.example/feed"]},
    ]


def test_refresh_uses_fallbacks_and_keeps_old_items_on_failure(settings, fake_fetch):
    configure(settings)
    fake_fetch.responses.update({"https://fallback.example/kev.json": KEV, "https://adv.example/all.xml": RSS, "https://news.example/feed": ATOM})
    assert services.refresh_due_feeds() == 3
    kev = FeedSnapshot.objects.get(source="kev")
    assert kev.ok and kev.extra["total"] == 4
    assert fake_fetch.calls[:2] == ["https://primary.example/kev.json", "https://fallback.example/kev.json"]

    assert services.refresh_due_feeds() == 0  # not due again for 3 hours
    FeedSnapshot.objects.update(attempted_at=timezone.now() - timedelta(hours=4))
    fake_fetch.responses.clear()  # every source is down now
    assert services.refresh_due_feeds() == 3
    news = FeedSnapshot.objects.get(source="news")
    assert not news.ok and news.error == "HTTP 404" and news.items[0]["title"] == "Atom entry"


def test_public_overview(settings, fake_fetch, anonymous):
    configure(settings)
    fake_fetch.responses.update({"https://primary.example/kev.json": KEV, "https://adv.example/all.xml": RSS, "https://news.example/feed": RSS})
    services.refresh_due_feeds()
    body = anonymous.get("/threats").json()
    assert body["kev"]["total"] == 4 and body["kev"]["items"][0]["cve"] == "CVE-2026-0001"
    assert "index" not in json.dumps(body["kev"])  # the full index stays on the server
    assert body["advisories"]["items"][0]["title"] == "Newer story"
    assert [n["id"] for n in body["news"]] == ["news"]
    assert {s["id"]: s["ok"] for s in body["sources"]} == {"kev": True, "adv": True, "news": True}
    assert anonymous.get("/threats/relevant").status_code == 401


def test_overview_before_any_refresh(settings, anonymous):
    configure(settings)
    body = anonymous.get("/threats").json()
    assert body["kev"] is None and body["news"] == [] and body["updated_at"] is None


def test_relevant_matches_software_seen_on_your_sites(settings, fake_fetch, as_user, verified_domain, fake_scanner, other_user):
    configure(settings)
    fake_fetch.responses.update({"https://primary.example/kev.json": KEV})
    services.refresh_due_feeds()
    report = make_report()
    disclosure = result(
        "software-version-disclosure",
        Status.WARN,
        "versions",
        severity=Severity.LOW,
        evidence={"headers": {"server": "Apache/2.4.49 (Unix)"}, "software": ["Apache/2.4.49 (Unix)", "PHP/8.1.2"]},
    )
    fake_scanner.next_report = type(report)(**{**report.__dict__, "results": tuple(r if r.check_id != "software-version-disclosure" else disclosure for r in report.results)})
    as_user.post(f"/domains/{verified_domain.id}/scans")
    run_worker_once()
    relevant = as_user.get("/threats/relevant").json()
    assert [r["product"] for r in relevant] == ["Apache HTTP Server", "PHP"]  # most exploited first
    apache, php = relevant
    assert apache["kev_count"] == 2 and apache["ransomware_count"] == 1
    assert apache["sites"] == [{"domain_id": str(verified_domain.id), "hostname": "example.com", "scan_id": apache["sites"][0]["scan_id"], "software": "Apache/2.4.49 (Unix)"}]
    assert {n["cve"] for n in apache["newest"]} == {"CVE-2021-41773", "CVE-2019-0211"}
    assert php["kev_count"] == 0  # PHPMailer is not PHP
    from tests.conftest import Api

    assert Api(other_user).get("/threats/relevant").json() == []  # only your own sites
