"""Legacy TLS protocol check: does the server still accept TLS 1.0 or 1.1?"""

from __future__ import annotations

from ..catalog import result
from ..net.tls import LegacyProbe
from ..results import CheckResult, Severity, Status

CHECK_IDS = ("tls-legacy-protocols",)


def evaluate(probe: LegacyProbe | None) -> list[CheckResult]:
    if probe is None:
        return [
            result(
                "tls-legacy-protocols",
                Status.NOT_APPLICABLE,
                "HTTPS is not available, so there are no TLS versions to test.",
            )
        ]
    evidence = {
        "ip": probe.ip,
        "accepted": list(probe.accepted),
        "refused": list(probe.refused),
        "untestable": list(probe.untestable),
        "errors": list(probe.errors),
    }
    if probe.accepted:
        versions = " and ".join(probe.accepted).replace("TLSv1.1", "TLS 1.1").replace("TLSv1", "TLS 1.0")
        return [
            result(
                "tls-legacy-protocols",
                Status.FAIL,
                f"The server still accepts {versions}. These versions have known weaknesses and are "
                "disabled in current browsers; supporting them only helps attackers force weaker connections.",
                severity=Severity.MEDIUM,
                evidence=evidence,
            )
        ]
    if probe.errors:
        return [
            result(
                "tls-legacy-protocols",
                Status.ERROR,
                "Testing for TLS 1.0/1.1 failed because of a network error.",
                evidence=evidence,
            )
        ]
    if not probe.refused:
        return [
            result(
                "tls-legacy-protocols",
                Status.NOT_APPLICABLE,
                "This scanner's TLS library cannot offer TLS 1.0/1.1, so they could not be tested.",
                evidence=evidence,
            )
        ]
    tested = " and ".join(probe.refused).replace("TLSv1.1", "TLS 1.1").replace("TLSv1", "TLS 1.0")
    return [
        result(
            "tls-legacy-protocols",
            Status.PASS,
            f"The server refuses {tested}.",
            evidence=evidence,
        )
    ]
