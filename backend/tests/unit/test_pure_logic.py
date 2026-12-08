"""Tests for backend logic that does not need Django: lifecycle, comparison,
verification values and PDF rendering."""

import pytest

from apps.domains.verification import expected_value, record_name, value_present
from apps.reports.pdf import render_comparison_report, render_scan_report
from apps.scans.compare import classify, compare_results, score_delta
from apps.scans.lifecycle import (
    ACCEPTED_RISK,
    OPEN,
    REOPENED,
    RESOLVED,
    InvalidTransition,
    manual_transition,
    next_state,
)

# --- lifecycle -------------------------------------------------------------------


@pytest.mark.parametrize(
    "current, status, expected",
    [
        (None, "fail", OPEN),
        (None, "warn", OPEN),
        (None, "pass", None),  # a pass never creates a record
        (None, "error", None),
        (OPEN, "pass", RESOLVED),
        (REOPENED, "pass", RESOLVED),
        (ACCEPTED_RISK, "pass", RESOLVED),
        (OPEN, "fail", OPEN),
        (RESOLVED, "fail", REOPENED),
        (RESOLVED, "pass", RESOLVED),
        (OPEN, "error", OPEN),  # an error proves nothing
        (OPEN, "not_applicable", OPEN),
        (ACCEPTED_RISK, "fail", ACCEPTED_RISK),
    ],
)
def test_next_state(current, status, expected):
    assert next_state(current, status) == expected


def test_manual_transitions():
    assert manual_transition(OPEN, ACCEPTED_RISK) == ACCEPTED_RISK
    assert manual_transition(ACCEPTED_RISK, OPEN) == OPEN
    with pytest.raises(InvalidTransition):
        manual_transition(OPEN, RESOLVED)  # only a scan can resolve
    with pytest.raises(InvalidTransition):
        manual_transition(RESOLVED, ACCEPTED_RISK)


# --- comparison ------------------------------------------------------------------


@pytest.mark.parametrize(
    "before, after, change",
    [
        ("fail", "pass", "resolved"),
        ("warn", "pass", "resolved"),
        ("fail", "fail", "persisting"),
        ("pass", "fail", "regressed"),
        (None, "fail", "new"),
        ("not_applicable", "warn", "new"),
        ("fail", None, "unverified"),
        ("fail", "error", "unverified"),
        ("fail", "not_applicable", "unverified"),
        ("pass", "pass", "unchanged"),
        (None, "pass", "unchanged"),
    ],
)
def test_classify(before, after, change):
    assert classify(before, after) == change


def _r(fp, status, severity="info", title="T"):
    return {"fingerprint": fp, "check_id": fp, "title": title, "subject": "", "category": "http", "status": status, "severity": severity}


def test_compare_results_orders_and_counts():
    base = [_r("hsts", "fail", "medium", "HSTS"), _r("csp", "warn", "low", "CSP"), _r("nosniff", "pass")]
    target = [_r("hsts", "pass", title="HSTS"), _r("csp", "warn", "low", "CSP"), _r("nosniff", "fail", "low", "nosniff")]
    out = compare_results(base, target)
    assert [e["change"] for e in out["entries"]] == ["resolved", "regressed", "persisting"]
    assert out["summary"]["resolved"] == 1 and out["summary"]["regressed"] == 1


def test_score_delta_only_when_both_complete():
    assert score_delta(60, 85, True, True) == 25
    assert score_delta(60, 85, True, False) is None
    assert score_delta(None, 85, True, True) is None


# --- verification values -----------------------------------------------------------


def test_verification_values():
    value = expected_value("secret", "abc")
    assert value.startswith("veriharden-verification=") and len(value) == len("veriharden-verification=") + 40
    assert value == expected_value(b"secret", "abc")
    assert value != expected_value("secret", "abd")
    assert value != expected_value("other", "abc")
    assert record_name("www.example.com") == "_veriharden.www.example.com"
    assert value_present(["unrelated", f"  {value} "], value)
    assert not value_present(["veriharden-verification=nope"], value)


# --- PDF ---------------------------------------------------------------------------

HOSTILE = "<script>alert(1)</script> <font color=red>x</font> & </para> 日本 مرحبا"


def _payload():
    finding = {
        "check_id": "hsts",
        "title": "Strict-Transport-Security (HSTS)",
        "category": "http",
        "status": "fail",
        "severity": "medium",
        "subject": "",
        "summary": "Missing " + HOSTILE,
        "evidence": {"header": HOSTILE, "long": "x" * 5000, "nested": {"a": [1, 2, 3]}},
        "remediation": {"risk": "Risk " + HOSTILE, "fix_summary": "Fix", "caution": "Careful"},
    }
    passed = {**finding, "check_id": "csp", "title": "CSP", "status": "pass", "severity": "info", "subject": HOSTILE}
    return {
        "hostname": "example.com",
        "scan_id": "1234",
        "score": 87,
        "score_complete": True,
        "scope_statement": "Scope.",
        "started_at": "2026-12-08T10:00:00+00:00",
        "completed_at": "2026-12-08T10:00:30+00:00",
        "engine_version": "0.1.0",
        "ruleset_version": "2026.12.1",
        "resolved_ips": {"a": ["93.184.215.14"], "aaaa": []},
        "results": [finding, passed, {**finding, "check_id": "x", "status": "error", "title": "Errored"}],
    }


def test_scan_report_renders_hostile_text_safely():
    pdf = render_scan_report(_payload())
    assert pdf.startswith(b"%PDF") and len(pdf) > 2000


def test_comparison_report_renders():
    entries = compare_results([_r("hsts", "fail", "medium", HOSTILE)], [_r("hsts", "pass", title=HOSTILE)])
    pdf = render_comparison_report(
        {
            "hostname": "example.com",
            "base": {"id": "a", "score": 60, "score_complete": True, "completed_at": "2026-12-01T00:00:00+00:00"},
            "target": {"id": "b", "score": 90, "score_complete": True, "completed_at": "2026-12-08T00:00:00+00:00"},
            "score_delta": 30,
            **entries,
        }
    )
    assert pdf.startswith(b"%PDF")
