"""Cookie attribute checks.

Only cookie names and attributes are recorded. Cookie values can be session
tokens, so they are never stored.

Limitation: one unauthenticated request only sees cookies set on the landing
response. Cookies set after login are not visible to this check.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from ..catalog import result
from ..net.http import FetchChain
from ..results import CheckResult, Severity, Status

CHECK_IDS = ("cookies-observed", "cookie-secure", "cookie-httponly", "cookie-samesite")

_SESSION_HINT = re.compile(
    r"(sess|sid$|^sid|auth|token|login|jwt|remember|phpsessid|jsessionid|asp\.net_sessionid|connect\.sid|_session$)",
    re.IGNORECASE,
)
_CSRF_HINT = re.compile(r"(csrf|xsrf)", re.IGNORECASE)


@dataclass(frozen=True)
class ParsedCookie:
    name: str
    secure: bool
    httponly: bool
    samesite: str | None
    domain: str | None
    path: str | None
    max_age: str | None
    expires: str | None
    partitioned: bool
    set_on: str

    @property
    def session_like(self) -> bool:
        return bool(_SESSION_HINT.search(self.name)) and not self.csrf_like

    @property
    def csrf_like(self) -> bool:
        return bool(_CSRF_HINT.search(self.name))

    def is_deletion(self, now: datetime) -> bool:
        if self.max_age is not None:
            try:
                return int(self.max_age) <= 0
            except ValueError:
                return False
        if self.expires:
            try:
                when = parsedate_to_datetime(self.expires)
            except (TypeError, ValueError, IndexError):
                return False
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            return when < now
        return False

    def to_evidence(self) -> dict:
        return {
            "name": self.name,
            "secure": self.secure,
            "httponly": self.httponly,
            "samesite": self.samesite,
            "domain": self.domain,
            "path": self.path,
            "max_age": self.max_age,
            "expires": self.expires,
            "partitioned": self.partitioned,
            "set_on": self.set_on,
        }


def parse_set_cookie(header: str, set_on: str) -> ParsedCookie | None:
    parts = header.split(";")
    name, sep, _value = parts[0].partition("=")  # the value is deliberately discarded
    name = name.strip()
    if not sep or not name:
        return None
    attrs: dict[str, str | bool] = {}
    for part in parts[1:]:
        key, has_value, value = part.strip().partition("=")
        key = key.strip().lower()
        if key and key not in attrs:
            attrs[key] = value.strip() if has_value else True

    def text(key: str) -> str | None:
        value = attrs.get(key)
        return value if isinstance(value, str) else None

    samesite = text("samesite")
    return ParsedCookie(
        name=name[:128],
        secure="secure" in attrs,
        httponly="httponly" in attrs,
        samesite=samesite.capitalize() if samesite else None,
        domain=text("domain"),
        path=text("path"),
        max_age=text("max-age"),
        expires=text("expires"),
        partitioned="partitioned" in attrs,
        set_on=set_on,
    )


def collect_cookies(chain: FetchChain | None, now: datetime) -> list[ParsedCookie]:
    if chain is None:
        return []
    cookies: dict[str, ParsedCookie] = {}
    for response in chain.responses:
        for header in response.header_all("set-cookie"):
            cookie = parse_set_cookie(header, response.url)
            if cookie is None:
                continue
            if cookie.is_deletion(now):
                cookies.pop(cookie.name, None)
            else:
                cookies[cookie.name] = cookie
    return list(cookies.values())


def evaluate(chain: FetchChain | None, *, is_https: bool, now: datetime) -> list[CheckResult]:
    cookies = collect_cookies(chain, now)
    if not cookies:
        return [
            result(
                "cookies-observed",
                Status.PASS,
                "No cookies were set on the landing page response. Cookies set after login are not visible to this assessment.",
                evidence={"cookie_names": []},
            )
        ]
    results = [
        result(
            "cookies-observed",
            Status.PASS,
            f"{len(cookies)} cookie(s) set on the landing page response. Cookies set after login are not visible to this assessment.",
            evidence={"cookie_names": [c.name for c in cookies]},
        )
    ]
    for cookie in cookies:
        results += [_secure(cookie, is_https), _httponly(cookie), _samesite(cookie)]
    return results


def _secure(cookie: ParsedCookie, is_https: bool) -> CheckResult:
    evidence = cookie.to_evidence()
    if not is_https:
        return result(
            "cookie-secure",
            Status.NOT_APPLICABLE,
            f"Cookie {cookie.name} is served over plain HTTP; enable HTTPS first (see the HTTPS findings).",
            evidence=evidence,
            subject=cookie.name,
        )
    if cookie.secure:
        return result("cookie-secure", Status.PASS, f"Cookie {cookie.name} has the Secure attribute.", evidence=evidence, subject=cookie.name)
    severity = Severity.MEDIUM if cookie.session_like else Severity.LOW
    kind = "looks like a session or login cookie and" if cookie.session_like else ""
    return result(
        "cookie-secure",
        Status.FAIL,
        f"Cookie {cookie.name} {kind} lacks the Secure attribute, so it can be sent over unencrypted HTTP.".replace("  ", " "),
        severity=severity,
        evidence=evidence,
        subject=cookie.name,
    )


def _httponly(cookie: ParsedCookie) -> CheckResult:
    evidence = cookie.to_evidence()
    if cookie.httponly:
        return result("cookie-httponly", Status.PASS, f"Cookie {cookie.name} has the HttpOnly attribute.", evidence=evidence, subject=cookie.name)
    if cookie.csrf_like:
        return result(
            "cookie-httponly",
            Status.NOT_APPLICABLE,
            f"Cookie {cookie.name} looks like a CSRF token, which page scripts often need to read, so HttpOnly is not expected.",
            evidence=evidence,
            subject=cookie.name,
        )
    if cookie.session_like:
        return result(
            "cookie-httponly",
            Status.FAIL,
            f"Cookie {cookie.name} looks like a session or login cookie but lacks HttpOnly, so a cross-site scripting bug could steal it.",
            severity=Severity.MEDIUM,
            evidence=evidence,
            subject=cookie.name,
        )
    return result(
        "cookie-httponly",
        Status.WARN,
        f"Cookie {cookie.name} lacks HttpOnly. If page scripts do not need to read it, add HttpOnly.",
        severity=Severity.INFO,
        evidence=evidence,
        subject=cookie.name,
    )


def _samesite(cookie: ParsedCookie) -> CheckResult:
    evidence = cookie.to_evidence()
    value = cookie.samesite
    if value is None:
        severity = Severity.LOW if cookie.session_like else Severity.INFO
        return result(
            "cookie-samesite",
            Status.WARN,
            f"Cookie {cookie.name} has no SameSite attribute. Browser defaults differ; set Lax or Strict explicitly.",
            severity=severity,
            evidence=evidence,
            subject=cookie.name,
        )
    if value not in ("Lax", "Strict", "None"):
        return result(
            "cookie-samesite",
            Status.WARN,
            f"Cookie {cookie.name} has an unrecognised SameSite value ({value!r}), so browsers ignore it.",
            severity=Severity.LOW,
            evidence=evidence,
            subject=cookie.name,
        )
    if value == "None" and not cookie.secure:
        return result(
            "cookie-samesite",
            Status.FAIL,
            f"Cookie {cookie.name} uses SameSite=None without Secure; browsers reject it, and it would be sent on cross-site requests.",
            severity=Severity.MEDIUM,
            evidence=evidence,
            subject=cookie.name,
        )
    if value == "None" and cookie.session_like:
        return result(
            "cookie-samesite",
            Status.WARN,
            f"Session-like cookie {cookie.name} uses SameSite=None, so it is sent on cross-site requests. Make sure CSRF protection is in place.",
            severity=Severity.LOW,
            evidence=evidence,
            subject=cookie.name,
        )
    return result("cookie-samesite", Status.PASS, f"Cookie {cookie.name} uses SameSite={value}.", evidence=evidence, subject=cookie.name)
