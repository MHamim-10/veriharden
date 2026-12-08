"""Turn stored scans into the plain payloads the PDF renderer expects."""

from __future__ import annotations

from django.utils import timezone

from apps.scans.compare import compare_results, score_delta
from apps.scans.serializers import comparable_results, remediation_for, scan_out
from veriharden_scanner import SCORE_SCOPE_STATEMENT


def scan_report_payload(scan) -> dict:
    results = []
    for row in scan.results.all():
        remediation = remediation_for(row.check_id) or {}
        results.append(
            {
                "check_id": row.check_id,
                "title": row.title,
                "category": row.category,
                "status": row.status,
                "severity": row.severity,
                "subject": row.subject,
                "summary": row.summary,
                "evidence": row.evidence,
                "remediation": {k: remediation.get(k, "") for k in ("risk", "fix_summary", "caution")},
            }
        )
    return {
        "hostname": scan.hostname,
        "scan_id": str(scan.id),
        "score": scan.score,
        "score_complete": scan.score_complete,
        "scope_statement": SCORE_SCOPE_STATEMENT,
        "started_at": scan.started_at,
        "completed_at": scan.completed_at,
        "engine_version": scan.engine_version,
        "ruleset_version": scan.ruleset_version,
        "resolved_ips": scan.resolved_ips or {},
        "results": results,
        "generated_at": timezone.now(),
    }


def comparison_payload(base, target) -> dict:
    comparison = compare_results(comparable_results(base), comparable_results(target))
    return {
        "hostname": target.hostname,
        "base": scan_out(base),
        "target": scan_out(target),
        "score_delta": score_delta(base.score, target.score, base.score_complete, target.score_complete),
        **comparison,
    }
