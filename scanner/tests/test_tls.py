"""TLS inspection and checks against real local TLS servers."""

import datetime as dt

import pytest
from support import LocalServer, closed_port, http_response, make_authority, make_leaf, server_tls_context

from veriharden_scanner.checks import tls as tls_checks
from veriharden_scanner.net.context import Deadline
from veriharden_scanner.net.tls import hostname_matches, inspect_tls
from veriharden_scanner.results import Severity, Status

HOST = "example.com"
UTC = dt.timezone.utc


def run(make_context, cert_key):
    srv = LocalServer(lambda p, h: http_response(200), tls=server_tls_context(*cert_key))
    try:
        ctx = make_context(https_port=srv.port)
        inspection = inspect_tls(ctx, HOST, ("127.0.0.1",), Deadline(10))
    finally:
        srv.close()
    results = {r.check_id: r for r in tls_checks.evaluate(inspection, HOST, dt.datetime.now(UTC))}
    return inspection, results


def test_valid_certificate(make_context, authority, pki_dir):
    inspection, results = run(make_context, make_leaf(pki_dir, authority, [HOST, f"www.{HOST}"], label="valid"))
    assert inspection.verified
    assert inspection.protocol in ("TLSv1.2", "TLSv1.3")
    assert all(r.status == Status.PASS for r in results.values())
    assert results["tls-certificate-expiry"].evidence["days_remaining"] > 80


def test_expired_certificate(make_context, authority, pki_dir):
    now = dt.datetime.now(UTC)
    _, results = run(
        make_context,
        make_leaf(pki_dir, authority, [HOST], not_before=now - dt.timedelta(days=100), not_after=now - dt.timedelta(days=3), label="expired"),
    )
    assert results["tls-certificate-trusted"].status == Status.PASS  # chain itself is fine
    assert results["tls-hostname-match"].status == Status.PASS
    expiry = results["tls-certificate-expiry"]
    assert expiry.status == Status.FAIL and expiry.severity == Severity.CRITICAL


def test_hostname_mismatch(make_context, authority, pki_dir):
    inspection, results = run(make_context, make_leaf(pki_dir, authority, ["other.example.net"], label="mismatch"))
    assert inspection.verify_code == 62
    assert results["tls-certificate-trusted"].status == Status.PASS
    mismatch = results["tls-hostname-match"]
    assert mismatch.status == Status.FAIL and mismatch.severity == Severity.CRITICAL
    assert "other.example.net" in mismatch.summary


def test_self_signed(make_context, pki_dir):
    _, results = run(make_context, make_leaf(pki_dir, None, [HOST], label="selfsigned"))
    trusted = results["tls-certificate-trusted"]
    assert trusted.status == Status.FAIL and trusted.severity == Severity.CRITICAL
    assert "self-signed" in trusted.summary
    assert results["tls-hostname-match"].status == Status.PASS


def test_unknown_authority(make_context, pki_dir):
    other_ca = make_authority(pki_dir, name="Untrusted Test Root")
    _, results = run(make_context, make_leaf(pki_dir, other_ca, [HOST], label="unknown-ca"))
    assert results["tls-certificate-trusted"].status == Status.FAIL


def test_expiring_soon(make_context, authority, pki_dir):
    now = dt.datetime.now(UTC)
    _, results = run(make_context, make_leaf(pki_dir, authority, [HOST], not_after=now + dt.timedelta(days=9), label="soon"))
    expiry = results["tls-certificate-expiry"]
    assert expiry.status == Status.FAIL and expiry.severity == Severity.MEDIUM


def test_port_closed(make_context):
    ctx = make_context(https_port=closed_port())
    inspection = inspect_tls(ctx, HOST, ("127.0.0.1",), Deadline(5))
    results = {r.check_id: r for r in tls_checks.evaluate(inspection, HOST, dt.datetime.now(UTC))}
    available = results["tls-https-available"]
    assert available.status == Status.FAIL and available.severity == Severity.HIGH
    assert results["tls-certificate-trusted"].status == Status.NOT_APPLICABLE


def test_plain_http_on_443_is_a_failed_handshake(make_context):
    srv = LocalServer(lambda p, h: http_response(400, reason="Bad Request"), respond_immediately=True)
    try:
        ctx = make_context(https_port=srv.port)
        inspection = inspect_tls(ctx, HOST, ("127.0.0.1",), Deadline(5))
    finally:
        srv.close()
    assert inspection.error_code == "handshake_failed"
    results = {r.check_id: r for r in tls_checks.evaluate(inspection, HOST, dt.datetime.now(UTC))}
    assert results["tls-https-available"].status == Status.FAIL


@pytest.mark.parametrize(
    "host, names, expected",
    [
        ("example.com", ["example.com"], True),
        ("WWW.example.com", ["www.example.com"], True),
        ("www.example.com", ["*.example.com"], True),
        ("example.com", ["*.example.com"], False),
        ("a.b.example.com", ["*.example.com"], False),
        ("www.example.com", ["*.com"], False),
        ("www.example.com", ["w*.example.com"], False),
        ("example.com", [], False),
    ],
)
def test_hostname_matching(host, names, expected):
    assert hostname_matches(host, names) is expected
