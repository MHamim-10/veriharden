"""Domain endpoints, including the domain-scoped assessment, findings and
comparison endpoints: /api/v1/domains/..."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from django.utils import timezone
from ninja import Field, Router, Schema
from pydantic import ConfigDict

from api.errors import ApiProblem
from apps.audit.services import log_event
from apps.core import ratelimit
from apps.reports.builders import comparison_payload
from apps.reports.pdf import render_comparison_report
from apps.scans import monitoring
from apps.scans.api import pdf_response
from apps.scans.models import FindingState, Scan
from apps.scans.schemas import ComparisonOut, FindingStateOut, FindingUpdateIn, ScanOut, SeverityCounts
from apps.scans.serializers import SEVERITIES, finding_out, scan_out
from apps.scans.services import change_finding_state, queue_scan

from . import services
from .models import Domain

router = Router(tags=["domains"])


class DomainCreateIn(Schema):
    model_config = ConfigDict(extra="forbid")
    hostname: str = Field(max_length=300)
    authorization_confirmed: bool


class ChallengeOut(Schema):
    record_type: str
    record_name: str
    record_value: str
    expires_at: datetime
    verified_at: datetime | None
    expired: bool


class MonitoringOut(Schema):
    frequency: str
    alerts: bool
    next_scheduled_at: datetime | None


class MonitoringIn(Schema):
    model_config = ConfigDict(extra="forbid")
    frequency: Literal["off", "daily", "weekly", "monthly"]
    alerts: bool = True


class DomainOut(Schema):
    id: UUID
    hostname: str
    status: str
    verified_at: datetime | None
    last_verified_at: datetime | None
    created_at: datetime
    latest_scan: ScanOut | None
    latest_completed_scan: ScanOut | None
    open_findings: SeverityCounts
    monitoring: MonitoringOut


class DomainDetailOut(DomainOut):
    authorization_attested_at: datetime
    challenge: ChallengeOut | None


class VerifyOut(Schema):
    verified: bool
    record_name: str
    expected_value: str
    observed_values: list[str]
    domain: DomainDetailOut


def domain_out(domain: Domain, *, detail: bool = False) -> dict:
    latest = domain.scans.order_by("-queued_at").first()
    latest_completed = domain.scans.filter(status=Scan.Status.COMPLETED).order_by("-completed_at").first()
    counts = dict.fromkeys(SEVERITIES, 0)
    for severity in domain.finding_states.filter(state__in=["open", "reopened"]).values_list("severity", flat=True):
        if severity in counts:
            counts[severity] += 1
    data = {
        "id": domain.id,
        "hostname": domain.hostname,
        "status": domain.status,
        "verified_at": domain.verified_at,
        "last_verified_at": domain.last_verified_at,
        "created_at": domain.created_at,
        "latest_scan": scan_out(latest) if latest else None,
        "latest_completed_scan": scan_out(latest_completed) if latest_completed else None,
        "open_findings": counts,
        "monitoring": {
            "frequency": domain.monitoring_frequency,
            "alerts": domain.monitoring_alerts,
            "next_scheduled_at": domain.next_scheduled_at,
        },
    }
    if detail:
        data["authorization_attested_at"] = domain.authorization_attested_at
        data["challenge"] = services.instructions(domain, services.latest_challenge(domain))
    return data


@router.get("", response=list[DomainOut])
def list_domains(request):
    return [domain_out(d) for d in services.active_domains(request.auth).order_by("hostname")]


@router.post("", response={201: DomainDetailOut})
def add_domain(request, payload: DomainCreateIn):
    ratelimit.hit("domain:add", str(request.auth.pk), limit=30, window=3600)
    domain = services.create_domain(request.auth, payload.hostname, payload.authorization_confirmed)
    log_event("domain.added", user=request.auth, request=request, target=domain, hostname=domain.hostname, authorization_attested=True)
    return 201, domain_out(domain, detail=True)


@router.get("/{uuid:domain_id}", response=DomainDetailOut)
def get_domain(request, domain_id: UUID):
    return domain_out(services.get_domain_for_user(request.auth, domain_id), detail=True)


@router.delete("/{uuid:domain_id}", response={204: None})
def delete_domain(request, domain_id: UUID):
    domain = services.get_domain_for_user(request.auth, domain_id)
    domain.deleted_at = timezone.now()
    domain.save(update_fields=["deleted_at"])
    log_event("domain.deleted", user=request.auth, request=request, target=domain, hostname=domain.hostname)
    return 204, None


@router.post("/{uuid:domain_id}/challenge", response=DomainDetailOut)
def new_challenge(request, domain_id: UUID):
    domain = services.get_domain_for_user(request.auth, domain_id)
    ratelimit.hit("domain:challenge", str(domain.pk), limit=10, window=3600)
    services.issue_challenge(domain)
    log_event("domain.challenge_issued", user=request.auth, request=request, target=domain)
    return domain_out(domain, detail=True)


@router.post("/{uuid:domain_id}/verify", response=VerifyOut)
def verify(request, domain_id: UUID):
    domain = services.get_domain_for_user(request.auth, domain_id)
    ratelimit.hit("domain:verify", str(domain.pk), limit=20, window=3600)
    result = services.verify_domain(domain)
    log_event("domain.verification_checked", user=request.auth, request=request, target=domain, verified=result.verified)
    domain.refresh_from_db()
    return {
        "verified": result.verified,
        "record_name": result.record_name,
        "expected_value": result.expected_value,
        "observed_values": result.observed_values,
        "domain": domain_out(domain, detail=True),
    }


@router.put("/{uuid:domain_id}/monitoring", response=DomainDetailOut)
def update_monitoring(request, domain_id: UUID, payload: MonitoringIn):
    domain = services.get_domain_for_user(request.auth, domain_id)
    ratelimit.hit("domain:monitoring", str(domain.pk), limit=30, window=3600)
    monitoring.set_monitoring(request.auth, domain, payload.frequency, payload.alerts, request=request)
    return domain_out(domain, detail=True)


@router.get("/{uuid:domain_id}/scans", response=list[ScanOut])
def list_scans(request, domain_id: UUID, limit: int = 50):
    domain = services.get_domain_for_user(request.auth, domain_id)
    limit = max(1, min(limit, 100))
    return [scan_out(s) for s in domain.scans.order_by("-queued_at")[:limit]]


@router.post("/{uuid:domain_id}/scans", response={202: ScanOut})
def start_scan(request, domain_id: UUID):
    domain = services.get_domain_for_user(request.auth, domain_id)
    scan = queue_scan(request.auth, domain, request=request)
    return 202, scan_out(scan)


@router.get("/{uuid:domain_id}/findings", response=list[FindingStateOut])
def list_findings(request, domain_id: UUID):
    domain = services.get_domain_for_user(request.auth, domain_id)
    return [finding_out(s) for s in FindingState.objects.filter(domain=domain)]


@router.patch("/{uuid:domain_id}/findings/{fingerprint}", response=FindingStateOut)
def update_finding(request, domain_id: UUID, fingerprint: str, payload: FindingUpdateIn):
    domain = services.get_domain_for_user(request.auth, domain_id)
    if len(fingerprint) != 32 or any(c not in "0123456789abcdef" for c in fingerprint):
        raise ApiProblem(404, "not_found", "Finding not found")
    state = change_finding_state(request.auth, domain, fingerprint, payload.state, payload.note, request=request)
    return finding_out(state)


def _comparison_scans(user, domain_id: UUID, base: UUID, target: UUID) -> tuple[Scan, Scan]:
    domain = services.get_domain_for_user(user, domain_id)
    if base == target:
        raise ApiProblem(422, "same_scan", "Choose two different assessments to compare.")
    scans = {s.id: s for s in domain.scans.filter(pk__in=[base, target], status=Scan.Status.COMPLETED)}
    if base not in scans or target not in scans:
        raise ApiProblem(404, "not_found", "Both assessments must be completed assessments of this domain.")
    before, after = scans[base], scans[target]
    if before.completed_at and after.completed_at and before.completed_at > after.completed_at:
        before, after = after, before  # always compare older -> newer
    return before, after


@router.get("/{uuid:domain_id}/compare", response=ComparisonOut)
def compare(request, domain_id: UUID, base: UUID, target: UUID):
    before, after = _comparison_scans(request.auth, domain_id, base, target)
    return comparison_payload(before, after)


@router.get("/{uuid:domain_id}/compare/report.pdf")
def compare_report(request, domain_id: UUID, base: UUID, target: UUID):
    before, after = _comparison_scans(request.auth, domain_id, base, target)
    content = render_comparison_report(comparison_payload(before, after))
    stamp = after.completed_at.strftime("%Y%m%d") if after.completed_at else "report"
    return pdf_response(content, f"veriharden-proof-{after.hostname}-{stamp}.pdf")
