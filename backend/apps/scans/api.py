"""Scan endpoints: /api/v1/scans/..."""

from __future__ import annotations

from uuid import UUID

from django.http import HttpResponse
from ninja import Router

from api.errors import ApiProblem
from apps.reports.builders import scan_report_payload
from apps.reports.pdf import render_scan_report

from .models import Scan
from .schemas import ResultOut, ScanDetailOut
from .serializers import result_out, scan_detail

router = Router(tags=["scans"])


def get_scan_for_user(user, scan_id) -> Scan:
    scan = (
        Scan.objects.select_related("domain")
        .filter(pk=scan_id, domain__user=user, domain__deleted_at__isnull=True)
        .first()
    )
    if scan is None:
        raise ApiProblem(404, "not_found", "Assessment not found")
    return scan


def pdf_response(content: bytes, filename: str) -> HttpResponse:
    response = HttpResponse(content, content_type="application/pdf")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    response["Cache-Control"] = "no-store"
    return response


@router.get("/{uuid:scan_id}", response=ScanDetailOut)
def get_scan(request, scan_id: UUID):
    return scan_detail(get_scan_for_user(request.auth, scan_id))


@router.get("/{uuid:scan_id}/results", response=list[ResultOut])
def get_results(request, scan_id: UUID, status: str | None = None, severity: str | None = None):
    scan = get_scan_for_user(request.auth, scan_id)
    rows = scan.results.all()
    if status:
        rows = rows.filter(status=status)
    if severity:
        rows = rows.filter(severity=severity)
    return [result_out(row) for row in rows]


@router.get("/{uuid:scan_id}/report.pdf")
def scan_report(request, scan_id: UUID):
    scan = get_scan_for_user(request.auth, scan_id)
    if scan.status != Scan.Status.COMPLETED:
        raise ApiProblem(409, "scan_not_completed", "This assessment has not completed, so there is no report.")
    content = render_scan_report(scan_report_payload(scan))
    stamp = scan.completed_at.strftime("%Y%m%d-%H%M") if scan.completed_at else "report"
    return pdf_response(content, f"veriharden-{scan.hostname}-{stamp}.pdf")
