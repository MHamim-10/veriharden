"""security.txt (RFC 9116): a published way to report security problems."""

from __future__ import annotations

from datetime import datetime

from ..catalog import result
from ..net.http import FetchChain
from ..results import CheckResult, Severity, Status

CHECK_IDS = ("security-txt",)
PATH = "/.well-known/security.txt"
MAX_BYTES = 16_384


def evaluate(chain: FetchChain | None, now: datetime) -> list[CheckResult]:
    if chain is None:
        return [result("security-txt", Status.NOT_APPLICABLE, "HTTPS is not available; security.txt must be served over HTTPS.")]
    final = chain.final
    if final is None:
        reason = chain.error.message if chain.error else "no response"
        return [result("security-txt", Status.ERROR, f"Fetching {PATH} failed: {reason}")]
    evidence: dict = {"url": final.url, "status": final.status, "content_type": final.header("content-type")}
    missing = Status.WARN
    if final.status != 200:
        return [
            result(
                "security-txt",
                missing,
                f"No security.txt was found at {PATH} (HTTP {final.status}). Publishing one tells researchers how to report problems to you.",
                severity=Severity.INFO,
                evidence=evidence,
            )
        ]
    content_type = (final.header("content-type") or "").lower()
    text = final.body.decode("utf-8", errors="replace")
    fields = _parse_fields(text)
    evidence["fields"] = {k: v[:3] for k, v in fields.items()}
    evidence["truncated"] = final.body_truncated
    if not content_type.startswith("text/plain") or "<html" in text[:500].lower():
        return [
            result(
                "security-txt",
                missing,
                f"{PATH} answers, but not as a plain-text security.txt file (Content-Type {content_type or 'missing'}). "
                "Many sites return their normal page for unknown paths.",
                severity=Severity.INFO,
                evidence=evidence,
            )
        ]
    problems = []
    if not fields.get("contact"):
        problems.append("it has no Contact field")
    expires = (fields.get("expires") or [None])[0]
    if expires is None:
        problems.append("it has no Expires field")
    else:
        parsed = _parse_time(expires)
        if parsed is None:
            problems.append("its Expires date cannot be read")
        elif parsed <= now:
            problems.append(f"it expired on {parsed.date().isoformat()}")
    if problems:
        return [
            result(
                "security-txt",
                Status.WARN,
                "security.txt is published, but " + " and ".join(problems) + ".",
                severity=Severity.INFO,
                evidence=evidence,
            )
        ]
    return [result("security-txt", Status.PASS, "A valid security.txt with a contact and a future expiry date is published.", evidence=evidence)]


def _parse_fields(text: str) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        name, _, value = line.partition(":")
        fields.setdefault(name.strip().lower(), []).append(value.strip())
    return fields


def _parse_time(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed
