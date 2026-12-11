"""Software version disclosure in response headers."""

from __future__ import annotations

import re

from ..catalog import result
from ..net.http import HttpResponse
from ..results import CheckResult, Severity, Status

CHECK_IDS = ("software-version-disclosure",)

# Headers that commonly name the software stack. Only values that include a
# version number are reported: "Server: nginx" alone is harmless.
_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-runtime-version")
_VERSION = re.compile(r"\d+\.\d+")
_ALWAYS_VERSIONED = {"x-aspnet-version", "x-aspnetmvc-version", "x-runtime-version"}


def evaluate(response: HttpResponse) -> list[CheckResult]:
    found: dict[str, str] = {}
    software: list[str] = []  # every software name seen, with or without a version
    for name in _HEADERS:
        value = response.header(name)
        if value is None:
            continue
        software.append(value[:200])
        if name in _ALWAYS_VERSIONED or _VERSION.search(value):
            found[name] = value[:200]
    evidence = {"url": response.url, "status": response.status, "headers": found, "software": software}
    if found:
        names = ", ".join(sorted(found))
        return [
            result(
                "software-version-disclosure",
                Status.WARN,
                f"Response headers reveal software versions ({names}). This tells attackers exactly which "
                "known vulnerabilities to try.",
                severity=Severity.LOW,
                evidence=evidence,
            )
        ]
    return [
        result(
            "software-version-disclosure",
            Status.PASS,
            "No software version numbers are disclosed in the response headers.",
            evidence=evidence,
        )
    ]
