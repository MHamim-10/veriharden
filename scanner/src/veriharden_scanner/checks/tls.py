"""TLS checks: availability, chain trust, hostname match, expiry."""

from __future__ import annotations

from datetime import datetime

from ..catalog import result
from ..net.tls import TIME_ERRORS, TlsInspection, hostname_matches
from ..results import CheckResult, Severity, Status

CHECK_IDS = (
    "tls-https-available",
    "tls-certificate-trusted",
    "tls-hostname-match",
    "tls-certificate-expiry",
)


def evaluate(inspection: TlsInspection, host: str, now: datetime) -> list[CheckResult]:
    results = [_availability(inspection)]
    cert = inspection.certificate
    if not inspection.handshake_ok or cert is None:
        reason = "HTTPS is not available, so there is no certificate to check."
        if inspection.handshake_ok:
            reason = "The server completed a handshake but its certificate could not be read."
        results += [
            result("tls-certificate-trusted", Status.NOT_APPLICABLE, reason),
            result("tls-hostname-match", Status.NOT_APPLICABLE, reason),
            result("tls-certificate-expiry", Status.NOT_APPLICABLE, reason),
        ]
        return results

    cert_evidence = cert.to_evidence()

    # Chain trust. OpenSSL reports the first error it meets: chain building
    # errors come first, then hostname mismatch, then validity dates. So a
    # hostname or date error means the chain itself was built and trusted.
    code = inspection.verify_code
    if inspection.verified or code in TIME_ERRORS or code == 62:
        results.append(
            result(
                "tls-certificate-trusted",
                Status.PASS,
                f"The certificate chains to a trusted authority ({cert.issuer}).",
                evidence={"issuer": cert.issuer, "verified": inspection.verified},
            )
        )
    else:
        detail = inspection.verify_message or "verification failed"
        summary = f"Browsers will not trust this certificate: {detail}."
        if cert.self_signed:
            summary = "The certificate is self-signed, so browsers will not trust it."
        results.append(
            result(
                "tls-certificate-trusted",
                Status.FAIL,
                summary,
                severity=Severity.CRITICAL,
                evidence={"verify_code": code, "verify_message": detail, **cert_evidence},
            )
        )

    # Hostname match, computed independently from the certificate's SANs.
    if hostname_matches(host, cert.san_dns):
        results.append(
            result(
                "tls-hostname-match",
                Status.PASS,
                f"The certificate is valid for {host}.",
                evidence={"hostname": host, "subject_alt_names": list(cert.san_dns)},
            )
        )
    else:
        names = ", ".join(cert.san_dns[:5]) or "no DNS names"
        results.append(
            result(
                "tls-hostname-match",
                Status.FAIL,
                f"The certificate does not cover {host} (it lists {names}).",
                severity=Severity.CRITICAL,
                evidence={"hostname": host, "subject_alt_names": list(cert.san_dns), "subject": cert.subject},
            )
        )

    results.append(_expiry(cert.not_before, cert.not_after, now))
    return results


def _availability(inspection: TlsInspection) -> CheckResult:
    if inspection.handshake_ok:
        return result(
            "tls-https-available",
            Status.PASS,
            f"HTTPS is available ({inspection.protocol or 'TLS'}).",
            evidence={"ip": inspection.ip, "protocol": inspection.protocol, "cipher": inspection.cipher},
        )
    code = inspection.error_code or "unknown"
    evidence = {"ip": inspection.ip, "error": code, "detail": inspection.error_message}
    if code == "timeout":
        return result(
            "tls-https-available",
            Status.ERROR,
            "Port 443 did not answer in time, so HTTPS availability could not be confirmed.",
            evidence=evidence,
        )
    if code == "connection_refused":
        return result(
            "tls-https-available",
            Status.FAIL,
            "Port 443 refused the connection: the site is not available over HTTPS.",
            severity=Severity.HIGH,
            evidence=evidence,
        )
    if code == "handshake_failed":
        return result(
            "tls-https-available",
            Status.FAIL,
            f"HTTPS is misconfigured: {inspection.error_message} The server may only support obsolete TLS versions or may not speak TLS on port 443.",
            severity=Severity.HIGH,
            evidence=evidence,
        )
    return result(
        "tls-https-available",
        Status.ERROR,
        f"HTTPS availability could not be determined: {inspection.error_message or code}.",
        evidence=evidence,
    )


def _expiry(not_before: datetime, not_after: datetime, now: datetime) -> CheckResult:
    days_left = (not_after - now).total_seconds() / 86400
    evidence = {
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": round(days_left, 1),
    }
    if now < not_before:
        return result(
            "tls-certificate-expiry",
            Status.FAIL,
            f"The certificate is not valid until {not_before:%Y-%m-%d}.",
            severity=Severity.CRITICAL,
            evidence=evidence,
        )
    if days_left < 0:
        return result(
            "tls-certificate-expiry",
            Status.FAIL,
            f"The certificate expired on {not_after:%Y-%m-%d} ({int(-days_left)} days ago).",
            severity=Severity.CRITICAL,
            evidence=evidence,
        )
    if days_left < 14:
        return result(
            "tls-certificate-expiry",
            Status.FAIL,
            f"The certificate expires in {int(days_left)} days ({not_after:%Y-%m-%d}).",
            severity=Severity.MEDIUM,
            evidence=evidence,
        )
    if days_left < 30:
        return result(
            "tls-certificate-expiry",
            Status.WARN,
            f"The certificate expires in {int(days_left)} days ({not_after:%Y-%m-%d}). Confirm automatic renewal is working.",
            severity=Severity.LOW,
            evidence=evidence,
        )
    return result(
        "tls-certificate-expiry",
        Status.PASS,
        f"The certificate is valid until {not_after:%Y-%m-%d} ({int(days_left)} days).",
        evidence=evidence,
    )
