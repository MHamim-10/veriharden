"""HTTP to HTTPS redirect check."""

from __future__ import annotations

from urllib.parse import urljoin, urlsplit

from ..catalog import result
from ..net.http import FetchChain
from ..results import CheckResult, Severity, Status

CHECK_IDS = ("http-to-https-redirect",)


def _hop(response) -> dict:
    return {
        "url": response.url,
        "status": response.status,
        "location": response.header("location"),
    }


def evaluate(http_chain: FetchChain) -> list[CheckResult]:
    hops = [_hop(r) for r in http_chain.responses]
    evidence = {"hops": hops, "stop_reason": http_chain.stop_reason}

    if not http_chain.responses:
        error = http_chain.error
        code = error.code if error else "unknown"
        evidence["error"] = code
        if code == "connection_refused":
            return [
                result(
                    "http-to-https-redirect",
                    Status.PASS,
                    "Port 80 is closed, so the site is never served over plain HTTP.",
                    evidence=evidence,
                )
            ]
        return [
            result(
                "http-to-https-redirect",
                Status.ERROR,
                f"Plain HTTP could not be checked: {error.message if error else 'no response'}",
                evidence=evidence,
            )
        ]

    # Did any hop send the visitor to an https:// URL?
    for response in http_chain.responses:
        location = response.header("location")
        if response.is_redirect and location:
            target = urlsplit(urljoin(response.url, location.strip()))
            if target.scheme == "https":
                same_host = target.hostname == urlsplit(response.url).hostname
                where = "the same host" if same_host else f"{target.hostname}"
                return [
                    result(
                        "http-to-https-redirect",
                        Status.PASS,
                        f"Plain HTTP requests are redirected to HTTPS ({response.status} to {where}).",
                        evidence=evidence,
                    )
                ]

    final = http_chain.final
    if http_chain.stop_reason == "cross_host":
        return [
            result(
                "http-to-https-redirect",
                Status.WARN,
                f"Plain HTTP redirects to another host over HTTP ({http_chain.unfollowed_location}). Assess that host too and make sure it upgrades to HTTPS.",
                severity=Severity.LOW,
                evidence=evidence,
            )
        ]
    if http_chain.stop_reason in ("redirect_loop", "too_many_redirects"):
        return [
            result(
                "http-to-https-redirect",
                Status.FAIL,
                "Plain HTTP requests end in a redirect loop instead of reaching HTTPS.",
                severity=Severity.MEDIUM,
                evidence=evidence,
            )
        ]
    return [
        result(
            "http-to-https-redirect",
            Status.FAIL,
            f"The site answers plain HTTP with status {final.status} instead of redirecting to HTTPS.",
            severity=Severity.MEDIUM,
            evidence=evidence,
        )
    ]
