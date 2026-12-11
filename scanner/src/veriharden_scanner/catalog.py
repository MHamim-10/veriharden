"""The list of checks VeriHarden runs, and the helper that builds results."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .evidence import clean, clip
from .results import Category, CheckResult, Severity, Status


@dataclass(frozen=True)
class CheckDefinition:
    check_id: str
    title: str
    category: Category
    # Informational checks never deduct points, and an error in one does not
    # make the score incomplete.
    informational: bool = False
    # Unscored checks (third-party reputation) are reported and tracked like any
    # other finding but never change the configuration score.
    scored: bool = True


_DEFINITIONS = (
    CheckDefinition("tls-https-available", "HTTPS availability", Category.TLS),
    CheckDefinition("tls-certificate-trusted", "Certificate chain trust", Category.TLS),
    CheckDefinition("tls-hostname-match", "Certificate hostname match", Category.TLS),
    CheckDefinition("tls-certificate-expiry", "Certificate expiry", Category.TLS),
    CheckDefinition("tls-legacy-protocols", "Legacy TLS versions (1.0/1.1)", Category.TLS),
    CheckDefinition("http-to-https-redirect", "HTTP to HTTPS redirect", Category.HTTP),
    CheckDefinition("hsts", "Strict-Transport-Security (HSTS)", Category.HTTP),
    CheckDefinition("csp", "Content-Security-Policy", Category.HTTP),
    CheckDefinition("x-content-type-options", "X-Content-Type-Options", Category.HTTP),
    CheckDefinition("clickjacking-protection", "Clickjacking protection", Category.HTTP),
    CheckDefinition("referrer-policy", "Referrer-Policy", Category.HTTP),
    CheckDefinition("permissions-policy", "Permissions-Policy", Category.HTTP, informational=True),
    CheckDefinition("cross-origin-opener-policy", "Cross-Origin-Opener-Policy", Category.HTTP, informational=True),
    CheckDefinition("software-version-disclosure", "Software version disclosure", Category.HTTP),
    CheckDefinition("security-txt", "security.txt", Category.HTTP, informational=True),
    CheckDefinition("cookies-observed", "Cookies observed", Category.COOKIES, informational=True),
    CheckDefinition("cookie-secure", "Cookie Secure attribute", Category.COOKIES),
    CheckDefinition("cookie-httponly", "Cookie HttpOnly attribute", Category.COOKIES),
    CheckDefinition("cookie-samesite", "Cookie SameSite attribute", Category.COOKIES),
    CheckDefinition("dns-addresses", "DNS address records", Category.DNS, informational=True),
    CheckDefinition("dns-caa", "CAA records", Category.DNS, informational=True),
    CheckDefinition("dns-spf", "SPF record", Category.DNS),
    CheckDefinition("dns-dmarc", "DMARC record", Category.DNS),
    CheckDefinition("dns-dnssec", "DNSSEC", Category.DNS, informational=True),
    CheckDefinition("rep-safe-browsing", "Google Safe Browsing", Category.REPUTATION, scored=False),
    CheckDefinition("rep-virustotal", "VirusTotal", Category.REPUTATION, scored=False),
    CheckDefinition("rep-urlhaus", "URLhaus malware URLs (abuse.ch)", Category.REPUTATION, scored=False),
)

CHECKS: dict[str, CheckDefinition] = {d.check_id: d for d in _DEFINITIONS}


def result(
    check_id: str,
    status: Status,
    summary: str,
    *,
    severity: Severity = Severity.INFO,
    evidence: dict[str, Any] | None = None,
    subject: str = "",
) -> CheckResult:
    """Build a CheckResult for a catalogued check.

    Severity only means something for failures and warnings; every other
    status is stored as informational so counts stay honest.
    """
    definition = CHECKS[check_id]
    if status not in (Status.FAIL, Status.WARN):
        severity = Severity.INFO
    return CheckResult(
        check_id=check_id,
        category=definition.category,
        title=definition.title,
        status=status,
        severity=severity,
        summary=clip(summary, 500),
        evidence=clean(evidence or {}),
        subject=clip(subject, 200),
    )


def error_results(check_ids: list[str] | tuple[str, ...], reason: str) -> list[CheckResult]:
    """Results for checks that could not run, so they are never silently missing."""
    return [
        result(check_id, Status.ERROR, f"This check could not be completed: {reason}")
        for check_id in check_ids
    ]
