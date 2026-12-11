"""Readiness, dashboard, check catalogue and remediation lookup."""

from __future__ import annotations

from datetime import timedelta

from django.conf import settings
from django.db import connection
from django.http import JsonResponse
from django.utils import timezone
from ninja import Router, Schema

from apps.domains.models import Domain
from apps.domains.services import active_domains
from apps.scans.models import FindingState, Scan
from apps.scans.schemas import DashboardOut, RemediationOut
from apps.scans.serializers import SEVERITIES, remediation_for, scan_out
from veriharden_scanner import CHECKS

from .errors import ApiProblem

router = Router(tags=["misc"])


class CheckOut(Schema):
    check_id: str
    title: str
    category: str
    informational: bool


@router.get("/health/ready", auth=None)
def ready(request):
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
    except Exception:
        return JsonResponse({"status": "unavailable"}, status=503)
    return {"status": "ok"}


@router.get("/checks", response=list[CheckOut])
def checks(request):
    return [
        {"check_id": d.check_id, "title": d.title, "category": str(d.category), "informational": d.informational}
        for d in CHECKS.values()
    ]


@router.get("/remediation/{check_id}", response=RemediationOut)
def remediation(request, check_id: str):
    entry = remediation_for(check_id)
    if entry is None:
        raise ApiProblem(404, "not_found", "No guidance for that check")
    return entry


def _point(scan: Scan) -> dict:
    return {
        "scan_id": scan.id,
        "domain_id": scan.domain_id,
        "hostname": scan.hostname,
        "score": scan.score,
        "score_complete": scan.score_complete,
        "completed_at": scan.completed_at,
    }


@router.get("/dashboard", response=DashboardOut)
def dashboard(request):
    user = request.auth
    domains = active_domains(user)
    completed = Scan.objects.filter(domain__in=domains, status=Scan.Status.COMPLETED)

    latest_scores = []
    for domain in domains.order_by("hostname"):
        latest = completed.filter(domain=domain).order_by("-completed_at").first()
        if latest:
            latest_scores.append(_point(latest))
    complete_scores = [p["score"] for p in latest_scores if p["score"] is not None and p["score_complete"]]

    counts = dict.fromkeys(SEVERITIES, 0)
    states = FindingState.objects.filter(domain__in=domains)
    for severity in states.filter(state__in=["open", "reopened"]).values_list("severity", flat=True):
        if severity in counts:
            counts[severity] += 1

    history = list(completed.order_by("-completed_at")[:30])
    history.reverse()
    recent = Scan.objects.filter(domain__in=domains).order_by("-queued_at")[:8]
    return {
        "domains_total": domains.count(),
        "domains_verified": domains.filter(status=Domain.Status.VERIFIED).count(),
        "average_score": round(sum(complete_scores) / len(complete_scores), 1) if complete_scores else None,
        "open_findings": counts,
        "accepted_risks": states.filter(state="accepted_risk").count(),
        "resolved_findings": states.filter(state="resolved").count(),
        "scans_last_24h": Scan.objects.filter(
            requested_by=user, trigger=Scan.Trigger.MANUAL, queued_at__gte=timezone.now() - timedelta(days=1)
        ).count(),
        "daily_scan_limit": settings.VERIHARDEN["SCANS_PER_USER_PER_DAY"],
        "latest_scores": latest_scores,
        "score_history": [_point(s) for s in history],
        "recent_scans": [scan_out(s) for s in recent],
    }
