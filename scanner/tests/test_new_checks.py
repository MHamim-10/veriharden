"""Checks added in ruleset 2026.12.2: legacy TLS, version disclosure, COOP, security.txt."""

import datetime as dt
import ssl
import warnings

import pytest
from support import LocalServer, http_response, make_leaf, server_tls_context

from veriharden_scanner.checks import disclosure, headers, security_txt, tls_protocols
from veriharden_scanner.net.context import Deadline
from veriharden_scanner.net.http import FetchChain, HttpFetchError, HttpResponse, _dechunk, fetch_chain
from veriharden_scanner.net.tls import LegacyProbe, probe_legacy_tls
from veriharden_scanner.results import Severity, Status

HOST = "example.com"
NOW = dt.datetime(2026, 12, 10, tzinfo=dt.timezone.utc)


def response(headers=(), status=200, body=b"", url="https://example.com/"):
    return HttpResponse(url, status, "", tuple(headers), "203.0.113.1", True, body)


# --- legacy TLS ----------------------------------------------------------------


def _legacy_server_context(cert_key):
    context = server_tls_context(*cert_key)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.minimum_version = ssl.TLSVersion.TLSv1
        context.maximum_version = ssl.TLSVersion.TLSv1_1
    context.set_ciphers("ALL:@SECLEVEL=0")
    return context


def test_modern_server_refuses_legacy_tls(make_context, authority, pki_dir):
    srv = LocalServer(lambda p, h: http_response(200), tls=server_tls_context(*make_leaf(pki_dir, authority, [HOST], label="modern")))
    try:
        probe = probe_legacy_tls(make_context(https_port=srv.port), HOST, "127.0.0.1", Deadline(10))
    finally:
        srv.close()
    (check,) = tls_protocols.evaluate(probe)
    assert probe.accepted == ()
    assert check.status in (Status.PASS, Status.NOT_APPLICABLE)  # N/A only if this OpenSSL lacks TLS 1.0/1.1


def test_server_accepting_legacy_tls_fails(make_context, authority, pki_dir):
    try:
        context = _legacy_server_context(make_leaf(pki_dir, authority, [HOST], label="legacy"))
    except (ssl.SSLError, ValueError):
        pytest.skip("this OpenSSL build cannot serve TLS 1.0/1.1")
    srv = LocalServer(lambda p, h: http_response(200), tls=context)
    try:
        probe = probe_legacy_tls(make_context(https_port=srv.port), HOST, "127.0.0.1", Deadline(10))
    finally:
        srv.close()
    if not probe.accepted and probe.untestable:
        pytest.skip("this OpenSSL build cannot offer TLS 1.0/1.1")
    (check,) = tls_protocols.evaluate(probe)
    assert "TLSv1.1" in probe.accepted
    assert check.status == Status.FAIL and check.severity == Severity.MEDIUM
    assert "TLS 1.1" in check.summary


def test_legacy_probe_outcomes():
    assert tls_protocols.evaluate(None)[0].status == Status.NOT_APPLICABLE
    assert tls_protocols.evaluate(LegacyProbe("1.2.3.4", errors=("TLSv1",)))[0].status == Status.ERROR
    assert tls_protocols.evaluate(LegacyProbe("1.2.3.4", untestable=("TLSv1", "TLSv1.1")))[0].status == Status.NOT_APPLICABLE
    accepted = tls_protocols.evaluate(LegacyProbe("1.2.3.4", accepted=("TLSv1",), refused=("TLSv1.1",)))[0]
    assert accepted.status == Status.FAIL and "TLS 1.0" in accepted.summary


def test_legacy_probe_respects_the_address_policy(make_context):
    import dataclasses

    from veriharden_scanner.net.policy import AddressPolicy, BlockedAddressError

    ctx = dataclasses.replace(make_context(), policy=AddressPolicy())  # production policy
    with pytest.raises(BlockedAddressError):
        probe_legacy_tls(ctx, HOST, "127.0.0.1", Deadline(5))


# --- software version disclosure ------------------------------------------------


@pytest.mark.parametrize(
    "header",
    [("Server", "Apache/2.4.41 (Ubuntu)"), ("X-Powered-By", "PHP/8.1.2"), ("X-AspNet-Version", "4.0.30319")],
)
def test_version_disclosure_warns(header):
    (check,) = disclosure.evaluate(response([header]))
    assert check.status == Status.WARN and check.severity == Severity.LOW
    assert header[0].lower() in check.evidence["headers"]


@pytest.mark.parametrize("headers_", [[], [("Server", "nginx")], [("Server", "cloudflare"), ("X-Powered-By", "Next.js")]])
def test_no_version_numbers_pass(headers_):
    assert disclosure.evaluate(response(headers_))[0].status == Status.PASS


# --- COOP ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "status"),
    [("same-origin", Status.PASS), ("same-origin-allow-popups; report-to=x", Status.PASS), ("unsafe-none", Status.WARN), (None, Status.WARN)],
)
def test_coop(value, status):
    hdrs = [("Cross-Origin-Opener-Policy", value)] if value else []
    results = {r.check_id: r for r in headers.evaluate(response(hdrs), is_https=True, is_redirect_page=False)}
    coop = results["cross-origin-opener-policy"]
    assert coop.status == status
    if status == Status.WARN:
        assert coop.severity == Severity.INFO


def test_coop_not_applicable_on_cross_host_redirect():
    results = {r.check_id: r for r in headers.evaluate(response(status=301), is_https=True, is_redirect_page=True)}
    assert results["cross-origin-opener-policy"].status == Status.NOT_APPLICABLE


# --- security.txt --------------------------------------------------------------

VALID = b"# hello\nContact: mailto:security@example.com\nExpires: 2027-06-01T00:00:00Z\n"


def chain_with(resp):
    chain = FetchChain("https")
    chain.responses.append(resp)
    return chain


def test_security_txt_valid():
    (check,) = security_txt.evaluate(chain_with(response([("Content-Type", "text/plain")], body=VALID)), NOW)
    assert check.status == Status.PASS
    assert check.evidence["fields"]["contact"] == ["mailto:security@example.com"]


@pytest.mark.parametrize(
    ("resp", "phrase"),
    [
        (response(status=404), "No security.txt"),
        (response([("Content-Type", "text/html")], body=b"<html>home</html>"), "not as a plain-text"),
        (response([("Content-Type", "text/plain")], body=b"<html>home</html>"), "not as a plain-text"),
        (response([("Content-Type", "text/plain")], body=b"Expires: 2027-06-01T00:00:00Z\n"), "no Contact"),
        (response([("Content-Type", "text/plain")], body=b"Contact: mailto:a@b.c\n"), "no Expires"),
        (response([("Content-Type", "text/plain")], body=b"Contact: mailto:a@b.c\nExpires: 2020-01-01T00:00:00Z\n"), "expired on 2020-01-01"),
        (response([("Content-Type", "text/plain")], body=b"Contact: mailto:a@b.c\nExpires: soon\n"), "cannot be read"),
    ],
)
def test_security_txt_problems_are_informational(resp, phrase):
    (check,) = security_txt.evaluate(chain_with(resp), NOW)
    assert check.status == Status.WARN and check.severity == Severity.INFO
    assert phrase in check.summary


def test_security_txt_without_https_or_response():
    assert security_txt.evaluate(None, NOW)[0].status == Status.NOT_APPLICABLE
    failed = FetchChain("https", error=HttpFetchError("timeout", "timed out"))
    assert security_txt.evaluate(failed, NOW)[0].status == Status.ERROR


# --- body reading (only used for security.txt) ----------------------------------


def test_dechunk():
    assert _dechunk(b"4\r\nWiki\r\n6;ext=1\r\npedia \r\n0\r\n\r\n") == b"Wikipedia "
    assert _dechunk(b"zz\r\nbad") == b""


def _tls_server(authority, pki_dir, reply):
    return LocalServer(lambda p, h: reply, tls=server_tls_context(*make_leaf(pki_dir, authority, [HOST], label="body")))


def test_body_is_read_and_capped(make_context, authority, pki_dir):
    reply = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + b"A" * 50_000
    srv = _tls_server(authority, pki_dir, reply)
    try:
        chain = fetch_chain(make_context(https_port=srv.port), HOST, ("127.0.0.1",), "https", Deadline(10), path="/.well-known/security.txt", max_body=1000)
    finally:
        srv.close()
    assert chain.final.body == b"A" * 1000 and chain.final.body_truncated
    assert srv.requests[0][0] == "/.well-known/security.txt"


def test_chunked_body(make_context, authority, pki_dir):
    reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\nContact:\r\n5\r\n x@y \r\n0\r\n\r\n"
    srv = _tls_server(authority, pki_dir, reply)
    try:
        chain = fetch_chain(make_context(https_port=srv.port), HOST, ("127.0.0.1",), "https", Deadline(10), path="/x", max_body=1000)
    finally:
        srv.close()
    assert chain.final.body == b"Contact: x@y "


def test_landing_page_body_is_never_read(make_context, authority, pki_dir):
    srv = _tls_server(authority, pki_dir, http_response(200))
    try:
        chain = fetch_chain(make_context(https_port=srv.port), HOST, ("127.0.0.1",), "https", Deadline(10))
    finally:
        srv.close()
    assert chain.final.body == b""
