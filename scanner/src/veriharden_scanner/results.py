"""Result types shared by every check."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any


class Status(StrEnum):
    PASS = "pass"  # noqa: S105 - not a password
    FAIL = "fail"
    WARN = "warn"
    ERROR = "error"
    NOT_APPLICABLE = "not_applicable"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Category(StrEnum):
    TLS = "tls"
    HTTP = "http"
    COOKIES = "cookies"
    DNS = "dns"
    REPUTATION = "reputation"  # third-party blocklists; reported, never scored


SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def compute_fingerprint(check_id: str, subject: str = "") -> str:
    """Stable identity of a finding across scans of the same hostname."""
    return hashlib.sha256(f"{check_id}\x1f{subject}".encode()).hexdigest()[:32]


def _now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class CheckResult:
    check_id: str
    category: Category
    title: str
    status: Status
    severity: Severity
    summary: str
    evidence: dict[str, Any]
    subject: str = ""
    observed_at: datetime = field(default_factory=_now)

    @property
    def fingerprint(self) -> str:
        return compute_fingerprint(self.check_id, self.subject)

    @property
    def is_finding(self) -> bool:
        return self.status in (Status.FAIL, Status.WARN)

    def to_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "category": self.category.value,
            "title": self.title,
            "status": self.status.value,
            "severity": self.severity.value,
            "summary": self.summary,
            "evidence": self.evidence,
            "subject": self.subject,
            "fingerprint": self.fingerprint,
            "observed_at": self.observed_at.isoformat(),
        }
