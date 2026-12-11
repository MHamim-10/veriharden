"""Deterministic security configuration score. Documented in docs/SCORING.md.

The score starts at 100. Each failure deducts points by severity, a warning
deducts half, and each category has a cap so one area cannot dominate.
If any non-informational check errored, the score is marked incomplete.

The score measures conformance with VeriHarden's configuration checks for one
hostname at one moment. It does not measure application vulnerabilities,
patch levels, or anything behind a login.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from dataclasses import dataclass

from .catalog import CHECKS
from .results import Category, CheckResult, Severity, Status

SEVERITY_POINTS = {
    Severity.CRITICAL: 40.0,
    Severity.HIGH: 20.0,
    Severity.MEDIUM: 8.0,
    Severity.LOW: 3.0,
    Severity.INFO: 0.0,
}
WARN_FACTOR = 0.5
CATEGORY_CAPS = {
    Category.TLS: 50.0,
    Category.HTTP: 30.0,
    Category.COOKIES: 10.0,
    Category.DNS: 10.0,
}

SCORE_SCOPE_STATEMENT = (
    "This score measures how well one hostname's HTTPS, header, cookie and DNS "
    "configuration matches VeriHarden's checks at the time of the scan. It is not "
    "a measure of overall website security: it does not test for application "
    "vulnerabilities, outdated software, or anything behind a login."
)


@dataclass(frozen=True)
class ScoreResult:
    score: int
    complete: bool
    deductions: dict[str, float]


def calculate_score(results: Iterable[CheckResult]) -> ScoreResult:
    raw: dict[Category, float] = {category: 0.0 for category in CATEGORY_CAPS}
    complete = True
    for item in results:
        definition = CHECKS.get(item.check_id)
        if definition is not None and not definition.scored:
            continue  # reputation lookups are reported separately, never scored
        if item.category not in raw:
            continue
        informational = definition.informational if definition else False
        if item.status == Status.ERROR and not informational:
            complete = False
        if item.status in (Status.FAIL, Status.WARN):
            points = SEVERITY_POINTS[item.severity]
            if item.status == Status.WARN:
                points *= WARN_FACTOR
            raw[item.category] += points
    capped = {category.value: min(CATEGORY_CAPS[category], value) for category, value in raw.items()}
    total = sum(capped.values())
    score = max(0, int(math.floor(100.0 - total + 0.5)))
    return ScoreResult(score=score, complete=complete, deductions=capped)
