"""Finding lifecycle rules for the Remediation Proof Engine. Pure functions, no Django.

A finding is identified per domain by its fingerprint (check id + subject).
The key rule: a finding only becomes ``resolved`` when a later scan records a
``pass`` for the same fingerprint. Errors, "not applicable" and simply not
seeing the subject again (for example a cookie that was not set this time)
never resolve anything.
"""

from __future__ import annotations

OPEN = "open"
RESOLVED = "resolved"
REOPENED = "reopened"
ACCEPTED_RISK = "accepted_risk"

STATES = (OPEN, RESOLVED, REOPENED, ACCEPTED_RISK)
FINDING_STATUSES = frozenset({"fail", "warn"})
ACTIVE_STATES = frozenset({OPEN, REOPENED, ACCEPTED_RISK})


class InvalidTransition(ValueError):
    pass


def next_state(current: str | None, result_status: str) -> str | None:
    """State after a new scan result. ``None`` means "no record exists"."""
    if result_status in FINDING_STATUSES:
        if current is None:
            return OPEN
        if current == RESOLVED:
            return REOPENED
        return current  # open, reopened and accepted_risk stay as they are
    if result_status == "pass":
        if current in ACTIVE_STATES:
            return RESOLVED
        return current  # a pass never creates a record
    return current  # error / not_applicable: nothing was verified


def manual_transition(current: str, requested: str) -> str:
    """Changes a user may make by hand: accept a risk, or undo that."""
    if requested == ACCEPTED_RISK and current in (OPEN, REOPENED):
        return ACCEPTED_RISK
    if requested == OPEN and current == ACCEPTED_RISK:
        return OPEN
    raise InvalidTransition(f"Cannot change a finding from {current} to {requested}.")
