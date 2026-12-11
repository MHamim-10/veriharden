"""HTTP security header checks."""

from __future__ import annotations

import re

from ..catalog import result
from ..net.http import HttpResponse
from ..results import CheckResult, Severity, Status

CHECK_IDS = (
    "hsts",
    "csp",
    "x-content-type-options",
    "clickjacking-protection",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
)

HSTS_MIN_RECOMMENDED = 15_552_000  # 180 days
_REFERRER_TOKENS = {
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
}
_REFERRER_UNSAFE = {"unsafe-url", "no-referrer-when-downgrade"}


def evaluate(response: HttpResponse, *, is_https: bool, is_redirect_page: bool) -> list[CheckResult]:
    """``is_redirect_page``: the last response we could fetch is a redirect to
    another host. Page-level headers (CSP, framing, ...) are not meaningful on
    a redirect, so those checks are reported as not applicable."""
    source = {"url": response.url, "status": response.status}
    results = [_hsts(response, is_https, source)]
    if is_redirect_page:
        reason = (
            f"{response.url} redirects to another host, so page headers are not assessed here. "
            "Add and assess the destination hostname."
        )
        for check_id in CHECK_IDS[1:]:
            results.append(result(check_id, Status.NOT_APPLICABLE, reason, evidence=source))
        return results
    csp_policies = _parse_csp_headers(response.header_all("content-security-policy"))
    results.append(_csp(response, csp_policies, source))
    results.append(_nosniff(response, source))
    results.append(_clickjacking(response, csp_policies, source))
    results.append(_referrer(response, source))
    results.append(_permissions(response, source))
    results.append(_coop(response, source))
    return results


# --- HSTS -----------------------------------------------------------------


def _hsts(response: HttpResponse, is_https: bool, source: dict) -> CheckResult:
    if not is_https:
        return result("hsts", Status.NOT_APPLICABLE, "HTTPS is not available, so HSTS cannot apply.", evidence=source)
    value = response.header("strict-transport-security")  # browsers use only the first one
    evidence = {**source, "header": value}
    if value is None:
        return result(
            "hsts",
            Status.FAIL,
            "No Strict-Transport-Security header: browsers may still try plain HTTP first, which can be intercepted.",
            severity=Severity.MEDIUM,
            evidence=evidence,
        )
    directives = _parse_directives(value)
    evidence["parsed"] = directives
    raw_age = directives.get("max-age")
    if raw_age is None or not str(raw_age).isdigit():
        return result(
            "hsts",
            Status.FAIL,
            "The Strict-Transport-Security header has no valid max-age, so browsers ignore it.",
            severity=Severity.MEDIUM,
            evidence=evidence,
        )
    max_age = int(raw_age)
    if max_age == 0:
        return result(
            "hsts",
            Status.FAIL,
            "Strict-Transport-Security sets max-age=0, which turns HSTS off.",
            severity=Severity.MEDIUM,
            evidence=evidence,
        )
    if max_age < HSTS_MIN_RECOMMENDED:
        return result(
            "hsts",
            Status.WARN,
            f"HSTS is enabled but max-age is only {max_age} seconds ({max_age // 86400} days). Six months or more is recommended.",
            severity=Severity.LOW,
            evidence=evidence,
        )
    extras = [name for name in ("includesubdomains", "preload") if name in directives]
    note = f" with {', '.join(extras)}" if extras else ""
    if response.tls_verified is False:
        note += ". Browsers ignore HSTS sent over an untrusted certificate, so fix the certificate first"
    return result(
        "hsts",
        Status.PASS,
        f"HSTS is enabled for {max_age // 86400} days{note}.",
        evidence=evidence,
    )


def _parse_directives(value: str) -> dict[str, str | bool]:
    out: dict[str, str | bool] = {}
    for part in value.split(";"):
        part = part.strip()
        if not part:
            continue
        name, sep, val = part.partition("=")
        name = name.strip().lower()
        if name in out:
            continue
        out[name] = val.strip().strip('"') if sep else True
    return out


# --- CSP ------------------------------------------------------------------


def _parse_csp_headers(values: list[str]) -> list[dict[str, list[str]]]:
    """Each header value may hold several comma-separated policies."""
    policies = []
    for value in values:
        for policy_text in value.split(","):
            directives: dict[str, list[str]] = {}
            for directive in policy_text.split(";"):
                tokens = directive.strip().split()
                if not tokens:
                    continue
                name = tokens[0].lower()
                if name not in directives:  # first occurrence wins
                    directives[name] = tokens[1:]
            if directives:
                policies.append(directives)
    return policies


def _script_sources(policy: dict[str, list[str]]) -> list[str] | None:
    for name in ("script-src", "default-src"):
        if name in policy:
            return [token.lower() for token in policy[name]]
    return None


def _csp(response: HttpResponse, policies: list[dict[str, list[str]]], source: dict) -> CheckResult:
    report_only = response.header_all("content-security-policy-report-only")
    evidence = {
        **source,
        "header": response.header_all("content-security-policy"),
        "report_only_header": report_only,
    }
    if not policies:
        if report_only:
            return result(
                "csp",
                Status.WARN,
                "A Content-Security-Policy is present only in report-only mode: violations are reported but not blocked.",
                severity=Severity.LOW,
                evidence=evidence,
            )
        return result(
            "csp",
            Status.WARN,
            "No Content-Security-Policy header. CSP limits the damage of cross-site scripting; introduce it in report-only mode first.",
            severity=Severity.LOW,
            evidence=evidence,
        )
    restricting = [p for p in policies if _script_sources(p) is not None]
    if not restricting:
        return result(
            "csp",
            Status.WARN,
            "A Content-Security-Policy is set but it does not restrict scripts (no script-src or default-src).",
            severity=Severity.LOW,
            evidence=evidence,
        )
    weaknesses = []
    for policy in restricting:
        sources = _script_sources(policy) or []
        has_nonce_or_hash = any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in sources)
        strict_dynamic = "'strict-dynamic'" in sources
        if "'unsafe-inline'" in sources and not has_nonce_or_hash and not strict_dynamic:
            weaknesses.append("allows inline scripts ('unsafe-inline')")
        if any(t in ("*", "http:", "https:", "data:") for t in sources) and not strict_dynamic:
            weaknesses.append("allows scripts from any host or scheme")
    if weaknesses and len(weaknesses) >= len(restricting):
        evidence["weaknesses"] = sorted(set(weaknesses))
        return result(
            "csp",
            Status.WARN,
            "The Content-Security-Policy " + " and ".join(sorted(set(weaknesses))) + ", which weakens its protection against cross-site scripting.",
            severity=Severity.LOW,
            evidence=evidence,
        )
    return result("csp", Status.PASS, "A Content-Security-Policy restricts where scripts can load from.", evidence=evidence)


# --- Other headers --------------------------------------------------------


def _nosniff(response: HttpResponse, source: dict) -> CheckResult:
    value = response.header("x-content-type-options")
    evidence = {**source, "header": value}
    if value is None:
        return result(
            "x-content-type-options",
            Status.FAIL,
            "No X-Content-Type-Options header: browsers may guess (sniff) content types, which can turn uploads into scripts.",
            severity=Severity.LOW,
            evidence=evidence,
        )
    if value.strip().lower() != "nosniff":
        return result(
            "x-content-type-options",
            Status.FAIL,
            f"X-Content-Type-Options has the value {value!r}; the only valid value is 'nosniff'.",
            severity=Severity.LOW,
            evidence=evidence,
        )
    return result("x-content-type-options", Status.PASS, "X-Content-Type-Options is set to nosniff.", evidence=evidence)


def _clickjacking(response: HttpResponse, policies: list[dict[str, list[str]]], source: dict) -> CheckResult:
    xfo = response.header("x-frame-options")
    ancestors = None
    for policy in policies:
        if "frame-ancestors" in policy:
            ancestors = policy["frame-ancestors"]
            break
    evidence = {**source, "x_frame_options": xfo, "csp_frame_ancestors": ancestors}
    if ancestors is not None:
        lowered = [t.lower() for t in ancestors]
        if "*" in lowered or "https:" in lowered or "http:" in lowered:
            return result(
                "clickjacking-protection",
                Status.FAIL,
                "CSP frame-ancestors allows any site to frame this page.",
                severity=Severity.LOW,
                evidence=evidence,
            )
        return result(
            "clickjacking-protection",
            Status.PASS,
            "CSP frame-ancestors controls which sites may frame this page.",
            evidence=evidence,
        )
    if xfo is not None:
        value = xfo.strip().upper()
        if value in ("DENY", "SAMEORIGIN"):
            return result("clickjacking-protection", Status.PASS, f"X-Frame-Options is set to {value}.", evidence=evidence)
        if value.startswith("ALLOW-FROM"):
            return result(
                "clickjacking-protection",
                Status.WARN,
                "X-Frame-Options uses ALLOW-FROM, which modern browsers ignore. Use CSP frame-ancestors instead.",
                severity=Severity.LOW,
                evidence=evidence,
            )
        return result(
            "clickjacking-protection",
            Status.FAIL,
            f"X-Frame-Options has an invalid value ({xfo!r}), so browsers ignore it.",
            severity=Severity.LOW,
            evidence=evidence,
        )
    return result(
        "clickjacking-protection",
        Status.FAIL,
        "Neither X-Frame-Options nor CSP frame-ancestors is set, so other sites can embed this page in a frame (clickjacking).",
        severity=Severity.LOW,
        evidence=evidence,
    )


def _referrer(response: HttpResponse, source: dict) -> CheckResult:
    value = response.header("referrer-policy")
    evidence = {**source, "header": value}
    if value is None:
        return result(
            "referrer-policy",
            Status.WARN,
            "No Referrer-Policy header. Current browsers default to strict-origin-when-cross-origin, so this is hardening rather than a weakness.",
            severity=Severity.INFO,
            evidence=evidence,
        )
    # The last token the browser recognises is the one applied.
    tokens = [t.strip().lower() for t in re.split(r"[,\s]+", value) if t.strip()]
    effective = next((t for t in reversed(tokens) if t in _REFERRER_TOKENS), None)
    evidence["effective"] = effective
    if effective is None:
        return result(
            "referrer-policy",
            Status.WARN,
            f"Referrer-Policy has no recognised value ({value!r}); browsers fall back to their default.",
            severity=Severity.LOW,
            evidence=evidence,
        )
    if effective in _REFERRER_UNSAFE:
        return result(
            "referrer-policy",
            Status.FAIL,
            f"Referrer-Policy is {effective}, which can leak full URLs (including paths and query strings) to other sites.",
            severity=Severity.LOW,
            evidence=evidence,
        )
    return result("referrer-policy", Status.PASS, f"Referrer-Policy is {effective}.", evidence=evidence)


def _permissions(response: HttpResponse, source: dict) -> CheckResult:
    value = response.header("permissions-policy")
    evidence = {**source, "header": value}
    if value is None:
        return result(
            "permissions-policy",
            Status.WARN,
            "No Permissions-Policy header. It is optional hardening that switches off browser features (camera, geolocation, ...) the site does not use.",
            severity=Severity.INFO,
            evidence=evidence,
        )
    return result("permissions-policy", Status.PASS, "A Permissions-Policy header is set.", evidence=evidence)


def _coop(response: HttpResponse, source: dict) -> CheckResult:
    value = response.header("cross-origin-opener-policy")
    evidence = {**source, "header": value}
    effective = (value or "").split(";", 1)[0].strip().lower()
    if effective in ("same-origin", "same-origin-allow-popups", "noopener-allow-popups"):
        return result(
            "cross-origin-opener-policy",
            Status.PASS,
            f"Cross-Origin-Opener-Policy is {effective}.",
            evidence=evidence,
        )
    summary = (
        "No Cross-Origin-Opener-Policy header. It is optional hardening that stops pages opened from other "
        "sites from keeping a handle on this page's window (used in some cross-site leak attacks)."
    )
    if value is not None:
        summary = f"Cross-Origin-Opener-Policy is {value!r}, which does not isolate this page from other sites' windows."
    return result("cross-origin-opener-policy", Status.WARN, summary, severity=Severity.INFO, evidence=evidence)
