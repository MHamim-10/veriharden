"""End-to-end assessments against local fixture sites, including SSRF cases."""

import pytest
from reputation_fakes import FakeServices
from support import FakeResolver, LocalServer, closed_port, http_response, make_leaf, server_tls_context

from veriharden_scanner.engine import AssessmentError, run_assessment
from veriharden_scanner.net.context import ScanContext
from veriharden_scanner.net.dns import DnsTimeout
from veriharden_scanner.net.policy import AddressPolicy
from veriharden_scanner.reputation import ReputationConfig
from veriharden_scanner.results import Status

HOST = "example.com"
SECURITY_TXT = (
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n"
    b"Contact: mailto:security@example.com\nExpires: 2099-01-01T00:00:00Z\n"
)


@pytest.fixture
def site(authority, pki_dir):
    """A well-configured local site: HTTP redirects to HTTPS, HTTPS sends good headers."""
    cert, key = make_leaf(pki_dir, authority, [HOST, f"www.{HOST}"], label="site")
    https = LocalServer(
        lambda p, h: SECURITY_TXT
        if p == "/.well-known/security.txt"
        else http_response(
            200,
            [
                ("Strict-Transport-Security", "max-age=31536000"),
                ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'"),
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "no-referrer"),
                ("Permissions-Policy", "camera=()"),
                ("Cross-Origin-Opener-Policy", "same-origin"),
                ("Server", "nginx"),
                ("Set-Cookie", "sessionid=topsecret; Path=/; Secure; HttpOnly; SameSite=Lax"),
            ],
        ),
        tls=server_tls_context(cert, key),
    )
    http = LocalServer(lambda p, h: http_response(301, [("Location", f"https://{HOST}{p}")], "Moved Permanently"))
    yield http, https
    http.close()
    https.close()


def good_dns(ip="127.0.0.1"):
    return FakeResolver(
        {
            (HOST, "A"): [ip],
            (HOST, "CAA"): ['0 issue "letsencrypt.org"'],
            (HOST, "TXT"): ["v=spf1 -all"],
            (f"_dmarc.{HOST}", "TXT"): ["v=DMARC1; p=reject"],
        },
        authenticated=[HOST],
    )


def test_well_configured_site_scores_100(site, make_context):
    http, https = site
    resolver = good_dns()
    services = FakeServices()
    keys = ReputationConfig(safe_browsing_key="k1", virustotal_key="k2", urlhaus_key="k3")
    ctx = make_context(resolver, http_port=http.port, https_port=https.port, reputation=keys, reputation_transport=services)
    report = run_assessment(HOST, ctx)
    statuses = {(r.check_id, r.subject): r.status for r in report.results}
    failing = {k: v for k, v in statuses.items() if v not in (Status.PASS,)}
    assert len(services.calls) == 3  # one lookup per reputation service
    assert failing == {}
    assert report.score.score == 100 and report.score.complete
    assert report.addresses.ipv4 == ("127.0.0.1",)
    # DNS rebinding defence: the address is resolved exactly once per scan.
    assert resolver.calls.count((HOST, "A")) == 2  # once to pin, once for the DNSSEC (AD) query
    assert "topsecret" not in repr([r.to_dict() for r in report.results])


def test_badly_configured_site(authority, pki_dir, make_context):
    cert, key = make_leaf(pki_dir, None, [HOST], label="bad-site")  # self-signed
    https = LocalServer(lambda p, h: http_response(200, [("Set-Cookie", "PHPSESSID=x; path=/")]), tls=server_tls_context(cert, key))
    http = LocalServer(lambda p, h: http_response(200))  # no redirect
    try:
        resolver = FakeResolver({(HOST, "A"): ["127.0.0.1"], (HOST, "MX"): ["10 mail.example.com."]})
        report = run_assessment(HOST, make_context(resolver, http_port=http.port, https_port=https.port))
    finally:
        http.close()
        https.close()
    results = {(r.check_id, r.subject): r for r in report.results}
    assert results[("tls-certificate-trusted", "")].status == Status.FAIL
    assert results[("http-to-https-redirect", "")].status == Status.FAIL
    assert results[("hsts", "")].status == Status.FAIL
    assert results[("cookie-secure", "PHPSESSID")].status == Status.FAIL
    assert results[("dns-spf", "")].status == Status.FAIL
    assert report.score.score < 50


@pytest.mark.parametrize(
    "addresses",
    [
        ["10.0.0.5"],
        ["169.254.169.254"],
        ["93.184.215.14", "192.168.1.10"],  # one private address is enough to refuse
    ],
)
def test_private_addresses_stop_the_scan(addresses, authority):
    resolver = FakeResolver({(HOST, "A"): addresses})
    ctx = ScanContext(resolver=resolver, policy=AddressPolicy(), ca_file=str(authority.path))
    with pytest.raises(AssessmentError) as info:
        run_assessment(HOST, ctx)
    assert info.value.code == "blocked_address"
    assert resolver.calls == [(HOST, "A"), (HOST, "AAAA")]  # nothing else happened


def test_loopback_is_blocked_by_the_production_policy(authority):
    resolver = FakeResolver({(HOST, "A"): ["127.0.0.1"]})
    with pytest.raises(AssessmentError) as info:
        run_assessment(HOST, ScanContext(resolver=resolver, ca_file=str(authority.path)))
    assert info.value.code == "blocked_address"


def test_ipv6_private_address_is_blocked(authority):
    resolver = FakeResolver({(HOST, "AAAA"): ["fd00:ec2::254"]})
    with pytest.raises(AssessmentError) as info:
        run_assessment(HOST, ScanContext(resolver=resolver, ca_file=str(authority.path)))
    assert info.value.code == "blocked_address"


def test_no_addresses_and_dns_errors(authority):
    with pytest.raises(AssessmentError) as info:
        run_assessment(HOST, ScanContext(resolver=FakeResolver({}), ca_file=str(authority.path)))
    assert info.value.code == "dns_no_addresses"
    failing = FakeResolver({(HOST, "A"): DnsTimeout(HOST), (HOST, "AAAA"): DnsTimeout(HOST)})
    with pytest.raises(AssessmentError) as info:
        run_assessment(HOST, ScanContext(resolver=failing, ca_file=str(authority.path)))
    assert info.value.code == "dns_error"


def test_invalid_hostnames_never_reach_dns(authority):
    resolver = FakeResolver({})
    for bad in ("http://example.com", "127.0.0.1", "localhost", "metadata.internal"):
        with pytest.raises(AssessmentError) as info:
            run_assessment(bad, ScanContext(resolver=resolver, ca_file=str(authority.path)))
        assert info.value.code == "invalid_hostname"
    assert resolver.calls == []


def test_site_without_https(make_context):
    http = LocalServer(lambda p, h: http_response(200, [("X-Frame-Options", "DENY")]))
    try:
        resolver = FakeResolver({(HOST, "A"): ["127.0.0.1"]})
        report = run_assessment(HOST, make_context(resolver, http_port=http.port, https_port=closed_port()))
    finally:
        http.close()
    results = {(r.check_id, r.subject): r for r in report.results}
    assert results[("tls-https-available", "")].status == Status.FAIL
    assert results[("hsts", "")].status == Status.NOT_APPLICABLE
    assert results[("clickjacking-protection", "")].status == Status.PASS  # headers read from HTTP
    assert results[("http-to-https-redirect", "")].status == Status.FAIL


def test_every_scan_reports_every_catalogued_check(site, make_context):
    from veriharden_scanner.catalog import CHECKS

    http, https = site
    report = run_assessment(HOST, make_context(good_dns(), http_port=http.port, https_port=https.port))
    reported = {r.check_id for r in report.results}
    assert reported == set(CHECKS)
    assert len({r.fingerprint for r in report.results}) == len(report.results)  # unique per scan
