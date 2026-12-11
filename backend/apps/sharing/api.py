"""Share links.

Owner endpoints (signed in): /api/v1/shares
Public, read-only endpoints (no account): /api/v1/shared/{token}
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from django.http import HttpResponse
from ninja import Field, Router, Schema
from pydantic import ConfigDict

from api.errors import ApiProblem
from apps.core import ratelimit
from apps.core.clientip import client_ip
from apps.domains.services import get_domain_for_user
from apps.reports.builders import comparison_payload, scan_report_payload
from apps.reports.pdf import render_comparison_report, render_scan_report
from apps.scans.api import pdf_response
from apps.scans.schemas import ComparisonEntryOut, ResultOut, SeverityCounts
from apps.scans.serializers import result_out, scan_detail

from . import services
from .models import ShareLink

router = Router(tags=["shares"])
public_router = Router(tags=["shared"], auth=None)

NOT_FOUND = "This link is invalid, has expired or has been revoked."


class ShareCreateIn(Schema):
    model_config = ConfigDict(extra="forbid")
    domain_id: UUID
    kind: Literal["scan", "comparison"]
    scan_id: UUID | None = None
    base_id: UUID | None = None
    target_id: UUID | None = None
    expires_in_days: Literal[1, 7, 30, 90] = 30
    label: str = Field(default="", max_length=100)


class ShareOut(Schema):
    id: UUID
    domain_id: UUID
    hostname: str
    kind: str
    scan_id: UUID
    base_scan_id: UUID | None
    label: str
    token_hint: str
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    active: bool
    view_count: int
    last_viewed_at: datetime | None


class ShareCreatedOut(ShareOut):
    token: str
    path: str


def share_out(link: ShareLink) -> dict:
    return {
        "id": link.id,
        "domain_id": link.domain_id,
        "hostname": link.domain.hostname,
        "kind": link.kind,
        "scan_id": link.scan_id,
        "base_scan_id": link.base_scan_id,
        "label": link.label,
        "token_hint": link.token_hint,
        "created_at": link.created_at,
        "expires_at": link.expires_at,
        "revoked_at": link.revoked_at,
        "active": link.is_active,
        "view_count": link.view_count,
        "last_viewed_at": link.last_viewed_at,
    }


@router.post("", response={201: ShareCreatedOut})
def create_share(request, payload: ShareCreateIn):
    ratelimit.hit("share:create", str(request.auth.pk), limit=50, window=3600)
    domain = get_domain_for_user(request.auth, payload.domain_id)
    link, token = services.create_share(
        request.auth,
        domain,
        kind=payload.kind,
        scan_id=payload.scan_id,
        base_id=payload.base_id,
        target_id=payload.target_id,
        expires_in_days=payload.expires_in_days,
        label=payload.label,
        request=request,
    )
    return 201, {**share_out(link), "token": token, "path": f"/share/{token}"}


@router.get("", response=list[ShareOut])
def list_shares(request, domain_id: UUID | None = None):
    if domain_id is not None:
        get_domain_for_user(request.auth, domain_id)  # 404 for someone else's domain
    return [share_out(link) for link in services.links_for_user(request.auth, domain_id)[:100]]


@router.delete("/{uuid:share_id}", response={204: None})
def revoke_share(request, share_id: UUID):
    services.revoke_share(request.auth, share_id, request=request)
    return 204, None


# --- public, read-only -----------------------------------------------------------------


class PublicScanOut(Schema):
    hostname: str
    status: str
    score: int | None
    score_complete: bool
    started_at: datetime | None
    completed_at: datetime | None
    engine_version: str
    ruleset_version: str
    resolved_ips: dict[str, list[str]]
    findings_by_severity: SeverityCounts
    status_counts: dict[str, int]
    deductions: dict[str, float]
    scope_statement: str


class PublicScanRef(Schema):
    score: int | None
    score_complete: bool
    completed_at: datetime | None
    engine_version: str
    ruleset_version: str


class PublicComparisonOut(Schema):
    base: PublicScanRef
    target: PublicScanRef
    score_delta: int | None
    summary: dict[str, int]
    entries: list[ComparisonEntryOut]


class SharedReportOut(Schema):
    kind: str
    hostname: str
    shared_at: datetime
    expires_at: datetime
    scan: PublicScanOut | None = None
    results: list[ResultOut] | None = None
    comparison: PublicComparisonOut | None = None


def _no_index(response: HttpResponse) -> None:
    response["Cache-Control"] = "no-store"
    response["X-Robots-Tag"] = "noindex, nofollow"
    response["Referrer-Policy"] = "no-referrer"


def _open(request, token: str, *, count_view: bool) -> ShareLink:
    ratelimit.hit("share:view", client_ip(request) or "unknown", limit=300, window=3600)
    link = services.open_share(token, count_view=count_view)
    if link is None:
        raise ApiProblem(404, "not_found", NOT_FOUND)
    return link


def _scan_ref(data: dict[str, Any]) -> dict[str, Any]:
    return {k: data[k] for k in ("score", "score_complete", "completed_at", "engine_version", "ruleset_version")}


@public_router.get("/{token}", response=SharedReportOut)
def shared_report(request, token: str, response: HttpResponse):
    link = _open(request, token, count_view=True)
    _no_index(response)
    data: dict[str, Any] = {
        "kind": link.kind,
        "hostname": link.scan.hostname,
        "shared_at": link.created_at,
        "expires_at": link.expires_at,
    }
    if link.kind == ShareLink.Kind.SCAN:
        detail = scan_detail(link.scan)
        data["scan"] = {k: v for k, v in detail.items() if k not in ("id", "domain_id", "error_code", "error_detail", "queued_at")}
        data["results"] = [result_out(row) for row in link.scan.results.all()]
    else:
        comparison = comparison_payload(link.base_scan, link.scan)
        data["comparison"] = {
            "base": _scan_ref(comparison["base"]),
            "target": _scan_ref(comparison["target"]),
            "score_delta": comparison["score_delta"],
            "summary": comparison["summary"],
            "entries": comparison["entries"],
        }
    return data


@public_router.get("/{token}/report.pdf")
def shared_report_pdf(request, token: str):
    link = _open(request, token, count_view=False)
    if link.kind == ShareLink.Kind.SCAN:
        content = render_scan_report(scan_report_payload(link.scan))
        stamp = link.scan.completed_at.strftime("%Y%m%d-%H%M") if link.scan.completed_at else "report"
        filename = f"veriharden-{link.scan.hostname}-{stamp}.pdf"
    else:
        content = render_comparison_report(comparison_payload(link.base_scan, link.scan))
        stamp = link.scan.completed_at.strftime("%Y%m%d") if link.scan.completed_at else "report"
        filename = f"veriharden-proof-{link.scan.hostname}-{stamp}.pdf"
    response = pdf_response(content, filename)
    _no_index(response)
    return response
