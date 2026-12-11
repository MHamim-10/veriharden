"""Model -> dict conversions used by the API and the PDF reports."""

from __future__ import annotations

from collections import Counter

from veriharden_scanner import SCORE_SCOPE_STATEMENT
from veriharden_scanner.remediation import load_knowledge_base

from .models import CheckResult, FindingState, Scan

SEVERITIES = ("critical", "high", "medium", "low", "info")


def scan_out(scan: Scan) -> dict:
    return {
        "id": scan.id,
        "domain_id": scan.domain_id,
        "hostname": scan.hostname,
        "status": scan.status,
        "trigger": scan.trigger,
        "score": scan.score,
        "score_complete": scan.score_complete,
        "queued_at": scan.queued_at,
        "started_at": scan.started_at,
        "completed_at": scan.completed_at,
        "error_code": scan.error_code,
        "error_detail": scan.error_detail,
        "engine_version": scan.engine_version,
        "ruleset_version": scan.ruleset_version,
    }


def scan_detail(scan: Scan) -> dict:
    by_severity = dict.fromkeys(SEVERITIES, 0)
    statuses: Counter = Counter()
    for status, severity in scan.results.values_list("status", "severity"):
        statuses[status] += 1
        if status in ("fail", "warn") and severity in by_severity:
            by_severity[severity] += 1
    ips = scan.resolved_ips or {}
    return {
        **scan_out(scan),
        "resolved_ips": {"a": list(ips.get("a", [])), "aaaa": list(ips.get("aaaa", []))},
        "findings_by_severity": by_severity,
        "status_counts": dict(statuses),
        "deductions": (scan.metadata or {}).get("deductions", {}),
        "scope_statement": SCORE_SCOPE_STATEMENT,
    }


def remediation_for(check_id: str) -> dict | None:
    entry = load_knowledge_base().get(check_id)
    return entry.to_dict() if entry else None


def result_out(row: CheckResult, *, with_remediation: bool = True) -> dict:
    return {
        "id": row.id,
        "check_id": row.check_id,
        "category": row.category,
        "subject": row.subject,
        "fingerprint": row.fingerprint,
        "status": row.status,
        "severity": row.severity,
        "title": row.title,
        "summary": row.summary,
        "evidence": row.evidence or {},
        "observed_at": row.observed_at,
        "remediation_version": row.remediation_version,
        "remediation": remediation_for(row.check_id) if with_remediation else None,
    }


def finding_out(state: FindingState) -> dict:
    return {
        "fingerprint": state.fingerprint,
        "check_id": state.check_id,
        "subject": state.subject,
        "title": state.title,
        "severity": state.severity,
        "state": state.state,
        "note": state.note,
        "updated_at": state.updated_at,
        "first_seen_scan_id": state.first_seen_scan_id,
        "last_seen_scan_id": state.last_seen_scan_id,
        "resolved_by_scan_id": state.resolved_by_scan_id,
    }


def comparable_results(scan: Scan) -> list[dict]:
    return list(scan.results.values("fingerprint", "check_id", "title", "subject", "category", "status", "severity", "summary"))
