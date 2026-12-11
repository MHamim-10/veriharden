"""Header, redirect, cookie and DNS check logic on synthetic inputs."""

import datetime as dt

import pytest
from support import FakeResolver

from veriharden_scanner.checks import cookies, dns_records, headers, redirects
from veriharden_scanner.net.context import Deadline
from veriharden_scanner.net.dns import DnsTimeout, ResolvedAddresses
from veriharden_scanner.net.http import FetchChain, HttpFetchError, HttpResponse
from veriharden_scanner.results import Severity, Status

NOW = dt.datetime(2026, 12, 8, tzinfo=dt.timezone.utc)


def response(headers=(), status=200, url="https://example.com/", verified=True):
    return HttpResponse(url=url, status=status, reason="", headers=tuple(headers), ip="203.0.113.1", tls_verified=verified)


def by_id(results):
    return {(r.check_id, r.subject): r for r in results}


# --- headers ----------------------------------------------------------------

GOOD_HEADERS = [
    ("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'self'; script-src 'self' 'nonce-abc'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
]


def test_well_configured_headers_all_pass():
    results = headers.evaluate(response(GOOD_HEADERS), is_https=True, is_redirect_page=False)
    assert {r.check_id: r.status for r in results} == {
        "hsts": Status.PASS,
        "csp": Status.PASS,
        "x-content-type-options": Status.PASS,
        "clickjacking-protection": Status.PASS,
        "referrer-policy": Status.PASS,
        "permissions-policy": Status.PASS,
        "cross-origin-opener-policy": Status.PASS,
    }


def test_missing_headers_are_graded_by_impact_not_absence():
    results = {r.check_id: r for r in headers.evaluate(response(), is_https=True, is_redirect_page=False)}
    assert (results["hsts"].status, results["hsts"].severity) == (Status.FAIL, Severity.MEDIUM)
    assert (results["csp"].status, results["csp"].severity) == (Status.WARN, Severity.LOW)
    assert (results["x-content-type-options"].status, results["x-content-type-options"].severity) == (Status.FAIL, Severity.LOW)
    assert results["clickjacking-protection"].status == Status.FAIL
    # Optional hardening never counts as a weakness.
    assert (results["referrer-policy"].status, results["referrer-policy"].severity) == (Status.WARN, Severity.INFO)
    assert (results["permissions-policy"].status, results["permissions-policy"].severity) == (Status.WARN, Severity.INFO)


@pytest.mark.parametrize(
    "value, status",
    [
        ("max-age=31536000", Status.PASS),
        ("max-age=0", Status.FAIL),
        ("max-age=86400", Status.WARN),
        ("includeSubDomains", Status.FAIL),
        ('max-age="31536000"', Status.PASS),
        ("max-age=abc", Status.FAIL),
    ],
)
def test_hsts_values(value, status):
    result = headers.evaluate(response([("Strict-Transport-Security", value)]), is_https=True, is_redirect_page=False)[0]
    assert result.status == status


def test_hsts_not_applicable_without_https():
    result = headers.evaluate(response(url="http://example.com/"), is_https=False, is_redirect_page=False)[0]
    assert result.status == Status.NOT_APPLICABLE


def test_only_first_hsts_header_counts():
    result = headers.evaluate(
        response([("Strict-Transport-Security", "max-age=0"), ("Strict-Transport-Security", "max-age=31536000")]),
        is_https=True,
        is_redirect_page=False,
    )[0]
    assert result.status == Status.FAIL


@pytest.mark.parametrize(
    "policy, status",
    [
        ("script-src 'self' 'unsafe-inline'", Status.WARN),
        ("script-src 'self' 'unsafe-inline' 'nonce-xyz'", Status.PASS),
        ("default-src *", Status.WARN),
        ("script-src 'strict-dynamic' 'nonce-a' https:", Status.PASS),
        ("upgrade-insecure-requests", Status.WARN),
        ("default-src 'self'", Status.PASS),
    ],
)
def test_csp_quality(policy, status):
    results = {r.check_id: r for r in headers.evaluate(response([("Content-Security-Policy", policy)]), is_https=True, is_redirect_page=False)}
    assert results["csp"].status == status


def test_report_only_csp_is_a_warning():
    results = {r.check_id: r for r in headers.evaluate(response([("Content-Security-Policy-Report-Only", "default-src 'self'")]), is_https=True, is_redirect_page=False)}
    assert results["csp"].status == Status.WARN
    assert "report-only" in results["csp"].summary


@pytest.mark.parametrize(
    "hdrs, status",
    [
        ([("X-Frame-Options", "DENY")], Status.PASS),
        ([("X-Frame-Options", "sameorigin")], Status.PASS),
        ([("X-Frame-Options", "ALLOW-FROM https://a.example")], Status.WARN),
        ([("X-Frame-Options", "yes please")], Status.FAIL),
        ([("Content-Security-Policy", "frame-ancestors https://partner.example")], Status.PASS),
        ([("Content-Security-Policy", "frame-ancestors *")], Status.FAIL),
    ],
)
def test_clickjacking_either_control_counts_once(hdrs, status):
    results = {r.check_id: r for r in headers.evaluate(response(hdrs), is_https=True, is_redirect_page=False)}
    assert results["clickjacking-protection"].status == status


def test_unsafe_referrer_policy_uses_last_recognised_token():
    results = {r.check_id: r for r in headers.evaluate(response([("Referrer-Policy", "no-referrer, unsafe-url")]), is_https=True, is_redirect_page=False)}
    assert results["referrer-policy"].status == Status.FAIL
    results = {r.check_id: r for r in headers.evaluate(response([("Referrer-Policy", "unsafe-url, foo, same-origin")]), is_https=True, is_redirect_page=False)}
    assert results["referrer-policy"].status == Status.PASS


def test_redirect_page_skips_page_headers_but_checks_hsts():
    results = {r.check_id: r for r in headers.evaluate(response(status=301), is_https=True, is_redirect_page=True)}
    assert results["hsts"].status == Status.FAIL
    assert results["csp"].status == Status.NOT_APPLICABLE
    assert results["clickjacking-protection"].status == Status.NOT_APPLICABLE


# --- redirects -----------------------------------------------------------------


def chain(*responses, stop_reason=None, unfollowed=None, error=None):
    c = FetchChain("http", list(responses), stop_reason, unfollowed, error)
    return c


def test_redirect_to_https_passes():
    c = chain(response([("Location", "https://example.com/")], status=301, url="http://example.com/"))
    assert redirects.evaluate(c)[0].status == Status.PASS


def test_redirect_to_https_on_another_host_passes():
    c = chain(response([("Location", "https://www.example.com/")], status=301, url="http://example.com/"), stop_reason="cross_host")
    assert redirects.evaluate(c)[0].status == Status.PASS


def test_plain_http_served_fails():
    result = redirects.evaluate(chain(response(status=200, url="http://example.com/")))[0]
    assert (result.status, result.severity) == (Status.FAIL, Severity.MEDIUM)


def test_port_80_closed_passes_and_timeout_errors():
    closed = chain(error=HttpFetchError("connection_refused", "refused"))
    assert redirects.evaluate(closed)[0].status == Status.PASS
    timeout = chain(error=HttpFetchError("timeout", "slow"))
    assert redirects.evaluate(timeout)[0].status == Status.ERROR


def test_http_redirect_to_other_host_over_http_warns():
    c = chain(response([("Location", "http://www.example.com/")], status=301, url="http://example.com/"), stop_reason="cross_host", unfollowed="http://www.example.com/")
    assert redirects.evaluate(c)[0].status == Status.WARN


# --- cookies -------------------------------------------------------------------


def cookie_chain(*set_cookies):
    return chain(response([("Set-Cookie", v) for v in set_cookies]))


def test_cookie_values_are_never_recorded():
    results = cookies.evaluate(cookie_chain("sessionid=SECRET-TOKEN-123; Path=/"), is_https=True, now=NOW)
    assert "SECRET-TOKEN-123" not in repr([r.to_dict() for r in results])


def test_session_cookie_without_flags():
    results = by_id(cookies.evaluate(cookie_chain("sessionid=abc; Path=/"), is_https=True, now=NOW))
    assert (results[("cookie-secure", "sessionid")].status, results[("cookie-secure", "sessionid")].severity) == (Status.FAIL, Severity.MEDIUM)
    assert (results[("cookie-httponly", "sessionid")].status, results[("cookie-httponly", "sessionid")].severity) == (Status.FAIL, Severity.MEDIUM)
    assert (results[("cookie-samesite", "sessionid")].status, results[("cookie-samesite", "sessionid")].severity) == (Status.WARN, Severity.LOW)


def test_well_configured_cookie_passes():
    results = by_id(cookies.evaluate(cookie_chain("__Host-sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"), is_https=True, now=NOW))
    for check in ("cookie-secure", "cookie-httponly", "cookie-samesite"):
        assert results[(check, "__Host-sid")].status == Status.PASS


def test_csrf_cookie_does_not_need_httponly():
    results = by_id(cookies.evaluate(cookie_chain("csrftoken=x; Secure; SameSite=Lax"), is_https=True, now=NOW))
    assert results[("cookie-httponly", "csrftoken")].status == Status.NOT_APPLICABLE


def test_samesite_none_without_secure():
    results = by_id(cookies.evaluate(cookie_chain("track=1; SameSite=None"), is_https=True, now=NOW))
    assert results[("cookie-samesite", "track")].status == Status.FAIL


def test_deleted_cookies_are_ignored():
    results = cookies.evaluate(cookie_chain("old=; Max-Age=0", "older=; Expires=Thu, 01 Jan 1970 00:00:00 GMT"), is_https=True, now=NOW)
    assert [r.check_id for r in results] == ["cookies-observed"]


def test_no_cookies_is_a_single_informational_result():
    results = cookies.evaluate(cookie_chain(), is_https=True, now=NOW)
    assert len(results) == 1 and results[0].status == Status.PASS


# --- DNS -----------------------------------------------------------------------

ADDR = ResolvedAddresses(("203.0.113.1",), ())


def dns_results(records, authenticated=()):
    resolver = FakeResolver(records, authenticated=authenticated)
    return {r.check_id: r for r in dns_records.evaluate(resolver, "www.example.com", ADDR, Deadline(10), 1.0)}


def test_dns_checks_good_configuration():
    results = dns_results(
        {
            ("www.example.com", "A"): ["203.0.113.1"],
            ("example.com", "CAA"): ['0 issue "letsencrypt.org"'],
            ("www.example.com", "TXT"): ["v=spf1 -all"],
            ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; sp=quarantine"],
        },
        authenticated=["www.example.com"],
    )
    assert results["dns-caa"].status == Status.PASS
    assert results["dns-caa"].evidence["found_at"] == "example.com"
    assert results["dns-spf"].status == Status.PASS
    assert results["dns-dmarc"].status == Status.PASS
    assert results["dns-dmarc"].evidence["effective_policy"] == "quarantine"  # sp= applies to the subdomain
    assert results["dns-dnssec"].status == Status.PASS


def test_dns_missing_records_without_mail_are_informational():
    results = dns_results({("www.example.com", "A"): ["203.0.113.1"]})
    for check in ("dns-caa", "dns-spf", "dns-dmarc", "dns-dnssec"):
        assert results[check].status == Status.WARN
        assert results[check].severity == Severity.INFO


def test_dns_missing_spf_and_dmarc_with_mail_fail():
    results = dns_results({("www.example.com", "A"): ["203.0.113.1"], ("www.example.com", "MX"): ["10 mx.example.com."]})
    assert (results["dns-spf"].status, results["dns-spf"].severity) == (Status.FAIL, Severity.LOW)
    assert (results["dns-dmarc"].status, results["dns-dmarc"].severity) == (Status.FAIL, Severity.LOW)


@pytest.mark.parametrize(
    "spf, status, severity",
    [
        (["v=spf1 include:_spf.example.net ~all"], Status.PASS, Severity.INFO),
        (["v=spf1 +all"], Status.FAIL, Severity.MEDIUM),
        (["v=spf1 a mx"], Status.WARN, Severity.LOW),
        (["v=spf1 ?all"], Status.WARN, Severity.LOW),
        (["v=spf1 -all", "v=spf1 ~all"], Status.FAIL, Severity.LOW),
        (["v=spf1 redirect=_spf.example.com"], Status.PASS, Severity.INFO),
    ],
)
def test_spf_variants(spf, status, severity):
    results = dns_results({("www.example.com", "A"): ["203.0.113.1"], ("www.example.com", "TXT"): spf})
    assert (results["dns-spf"].status, results["dns-spf"].severity) == (status, severity)


def test_dmarc_p_none_is_informational_warning():
    results = dns_results({("www.example.com", "A"): ["1.2.3.4"], ("_dmarc.www.example.com", "TXT"): ["v=DMARC1; p=none"]})
    assert (results["dns-dmarc"].status, results["dns-dmarc"].severity) == (Status.WARN, Severity.INFO)


def test_dns_timeout_becomes_error_not_a_finding():
    results = dns_results({("www.example.com", "A"): ["1.2.3.4"], ("www.example.com", "CAA"): DnsTimeout("www.example.com")})
    assert results["dns-caa"].status == Status.ERROR
