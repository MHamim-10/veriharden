"""The pinned HTTP client against local servers: redirects, limits, slow servers,
and the pinned-IP + SNI design over real TLS."""

import pytest
from support import LocalServer, closed_port, http_response, make_leaf, server_tls_context

from veriharden_scanner.net.context import Deadline, Timeouts
from veriharden_scanner.net.http import HttpFetchError, evaluate_redirect, fetch_chain, fetch_once
from veriharden_scanner.net.policy import AddressPolicy, BlockedAddressError

HOST = "example.com"
IPS = ("127.0.0.1",)


@pytest.fixture
def server():
    servers = []

    def start(responder, tls=None):
        s = LocalServer(responder, tls)
        servers.append(s)
        return s

    yield start
    for s in servers:
        s.close()


def deadline():
    return Deadline(10)


def test_reads_status_and_headers_but_not_body(server, make_context):
    srv = server(lambda path, h: http_response(200, [("X-Test", "a"), ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")]))
    ctx = make_context(http_port=srv.port)
    resp = fetch_once(ctx, HOST, IPS, "http", "/", deadline())
    assert resp.status == 200
    assert resp.header("x-test") == "a"
    assert resp.header_all("set-cookie") == ["a=1", "b=2"]
    assert resp.ip == "127.0.0.1"
    path, headers = srv.requests[0]
    assert path == "/"
    assert headers["host"] == HOST  # the real hostname is sent, not the IP
    assert headers["accept-encoding"] == "identity"
    assert "veriharden" in headers["user-agent"].lower()


def test_pinned_ip_with_sni_and_verified_certificate(server, make_context, authority, pki_dir):
    cert, key = make_leaf(pki_dir, authority, [HOST], label="pinned-ok")
    srv = server(lambda p, h: http_response(200, [("Strict-Transport-Security", "max-age=31536000")]), tls=server_tls_context(cert, key))
    ctx = make_context(https_port=srv.port)
    resp = fetch_once(ctx, HOST, IPS, "https", "/", deadline())
    assert resp.status == 200
    assert resp.tls_verified is True
    assert resp.header("strict-transport-security") == "max-age=31536000"


def test_untrusted_certificate_still_collects_headers_but_marks_unverified(server, make_context, pki_dir):
    cert, key = make_leaf(pki_dir, None, [HOST], label="pinned-selfsigned")
    srv = server(lambda p, h: http_response(200, [("X-Frame-Options", "DENY")]), tls=server_tls_context(cert, key))
    ctx = make_context(https_port=srv.port)
    resp = fetch_once(ctx, HOST, IPS, "https", "/", deadline())
    assert resp.tls_verified is False
    assert resp.header("x-frame-options") == "DENY"


def test_follows_same_host_redirect_http_to_https(server, make_context, authority, pki_dir):
    cert, key = make_leaf(pki_dir, authority, [HOST], label="redir")
    https = server(lambda p, h: http_response(200, [("X-Final", "yes")]), tls=server_tls_context(cert, key))
    http = server(lambda p, h: http_response(301, [("Location", f"https://{HOST}/welcome?x=1")], "Moved"))
    ctx = make_context(http_port=http.port, https_port=https.port)
    chain = fetch_chain(ctx, HOST, IPS, "http", deadline())
    assert [r.status for r in chain.responses] == [301, 200]
    assert chain.final.header("x-final") == "yes"
    assert https.requests[0][0] == "/welcome?x=1"
    assert chain.stop_reason is None


def test_does_not_follow_cross_host_or_internal_redirects(server, make_context):
    srv = server(lambda p, h: http_response(302, [("Location", "http://127.0.0.1:8080/admin")], "Found"))
    ctx = make_context(http_port=srv.port)
    chain = fetch_chain(ctx, HOST, IPS, "http", deadline())
    assert len(chain.responses) == 1
    assert chain.stop_reason == "cross_host"
    assert chain.unfollowed_location == "http://127.0.0.1:8080/admin"
    assert len(srv.requests) == 1  # nothing else was requested


@pytest.mark.parametrize(
    "location, follow, reason",
    [
        ("/next", True, "same_host"),
        ("https://example.com/a", True, "same_host"),
        ("HTTPS://EXAMPLE.COM/a", True, "same_host"),
        ("https://www.example.com/", False, "cross_host"),
        ("https://example.com.evil.net/", False, "cross_host"),
        ("https://example.com:8443/", False, "non_default_port"),
        ("https://user:pw@example.com/", False, "userinfo_in_location"),
        ("ftp://example.com/", False, "unsupported_scheme"),
        ("javascript:alert(1)", False, "unsupported_scheme"),
        ("file:///etc/passwd", False, "unsupported_scheme"),
        ("//169.254.169.254/latest/meta-data", False, "cross_host"),
        ("/a\r\nX-Injected: 1", False, "invalid_location"),
        ("/path with space", False, "invalid_location"),
    ],
)
def test_redirect_rules(location, follow, reason):
    decision = evaluate_redirect("http://example.com/", location, HOST)
    assert decision.follow is follow
    assert decision.reason == reason


def test_redirect_loop_and_limit(server, make_context):
    loop = server(lambda p, h: http_response(301, [("Location", "/a" if p == "/" else "/")]))
    ctx = make_context(http_port=loop.port)
    assert fetch_chain(ctx, HOST, IPS, "http", deadline()).stop_reason == "redirect_loop"

    counter = {"n": 0}

    def endless(path, headers):
        counter["n"] += 1
        return http_response(302, [("Location", f"/step{counter['n']}")])

    many = server(endless)
    ctx = make_context(http_port=many.port)
    chain = fetch_chain(ctx, HOST, IPS, "http", deadline())
    assert chain.stop_reason == "too_many_redirects"
    assert len(chain.responses) == ctx.max_redirects + 1


def test_connection_refused(make_context):
    ctx = make_context(http_port=closed_port())
    with pytest.raises(HttpFetchError) as info:
        fetch_once(ctx, HOST, IPS, "http", "/", deadline())
    assert info.value.code == "connection_refused"


def test_slow_header_drip_hits_the_deadline(server, make_context):
    drip = [(b"HTTP/1.1 200 OK\r\n", 0)] + [(b"X-Slow: 1\r\n", 0.25)] * 40
    srv = server(lambda p, h: drip)
    ctx = make_context(http_port=srv.port, timeouts=Timeouts(connect=1, read=1, request=1.5, dns=1, scan=10))
    with pytest.raises(HttpFetchError) as info:
        fetch_once(ctx, HOST, IPS, "http", "/", deadline())
    assert info.value.code == "timeout"


def test_header_size_cap(server, make_context):
    huge = [("X-Big", "a" * 1000)] * 80  # ~80 KB of headers
    srv = server(lambda p, h: http_response(200, huge))
    ctx = make_context(http_port=srv.port)
    with pytest.raises(HttpFetchError) as info:
        fetch_once(ctx, HOST, IPS, "http", "/", deadline())
    assert info.value.code == "headers_too_large"


def test_too_many_headers_is_malformed(server, make_context):
    srv = server(lambda p, h: http_response(200, [(f"X-{i}", "v") for i in range(150)]))
    ctx = make_context(http_port=srv.port)
    with pytest.raises(HttpFetchError) as info:
        fetch_once(ctx, HOST, IPS, "http", "/", deadline())
    assert info.value.code == "malformed_response"


def test_not_http_is_malformed(server, make_context):
    srv = server(lambda p, h: b"SSH-2.0-OpenSSH_9.6\r\n\r\n")
    ctx = make_context(http_port=srv.port)
    with pytest.raises(HttpFetchError) as info:
        fetch_once(ctx, HOST, IPS, "http", "/", deadline())
    assert info.value.code == "malformed_response"


def test_skips_informational_103_responses(server, make_context):
    srv = server(lambda p, h: b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n" + http_response(200, [("X-Real", "1")]))
    ctx = make_context(http_port=srv.port)
    resp = fetch_once(ctx, HOST, IPS, "http", "/", deadline())
    assert resp.status == 200 and resp.header("x-real") == "1"


def test_policy_is_rechecked_before_connecting(make_context):
    ctx = make_context(http_port=closed_port())
    strict = type(ctx)(**{**ctx.__dict__, "policy": AddressPolicy()})
    with pytest.raises(BlockedAddressError):
        fetch_once(strict, HOST, ("127.0.0.1",), "http", "/", deadline())


def test_rejects_unsafe_paths(make_context):
    ctx = make_context(http_port=closed_port())
    with pytest.raises(HttpFetchError) as info:
        fetch_once(ctx, HOST, IPS, "http", "/a b", deadline())
    assert info.value.code == "invalid_path"
