"""Scan queue, worker steps and the Remediation Proof Engine's state updates."""

from __future__ import annotations

import logging
from datetime import timedelta

from django.conf import settings
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from api.errors import ApiProblem
from apps.audit.services import log_event
from apps.domains.models import Domain
from apps.domains.services import recheck_ownership
from veriharden_scanner import AssessmentError, ReputationConfig, ScanContext, run_assessment
from veriharden_scanner.net.dns import DnsLookupError
from veriharden_scanner.remediation import load_knowledge_base

from . import lifecycle
from .models import CheckResult, FindingState, Scan

log = logging.getLogger("veriharden.scans")
ACTIVE = (Scan.Status.QUEUED, Scan.Status.RUNNING)


def reputation_config() -> ReputationConfig:
    keys = settings.REPUTATION_KEYS
    return ReputationConfig(
        safe_browsing_key=keys.get("SAFE_BROWSING", ""),
        virustotal_key=keys.get("VIRUSTOTAL", ""),
        urlhaus_key=keys.get("URLHAUS", ""),
    )


def get_scan_context() -> ScanContext:
    """The production scanner configuration. Replaced in tests."""
    return ScanContext.production(settings.SCANNER_DNS_RESOLVERS, reputation=reputation_config())


# --- queueing ---------------------------------------------------------------------


def queue_scan(user, domain: Domain, request=None) -> Scan:
    limits = settings.VERIHARDEN
    if domain.status != Domain.Status.VERIFIED:
        raise ApiProblem(409, "domain_not_verified", "Verify ownership first", "Only verified domains can be assessed.")
    now = timezone.now()
    with transaction.atomic():
        # Serialise queueing per domain (row lock on Postgres; SQLite locks the whole database).
        Domain.objects.select_for_update().filter(pk=domain.pk).first()
        if Scan.objects.filter(domain=domain, status__in=ACTIVE).exists():
            raise ApiProblem(409, "scan_in_progress", "An assessment is already running", "Wait for it to finish.")
        last = Scan.objects.filter(domain=domain).exclude(status=Scan.Status.FAILED).order_by("-queued_at").first()
        cooldown = limits["SCAN_COOLDOWN_SECONDS"]
        if last is not None:
            elapsed = (now - last.queued_at).total_seconds()
            if elapsed < cooldown:
                wait = int(cooldown - elapsed) + 1
                raise ApiProblem(
                    429,
                    "scan_cooldown",
                    "Please wait before assessing this domain again",
                    f"You can run the next assessment in {max(1, wait // 60)} minute(s).",
                    headers={"Retry-After": wait},
                    retry_after=wait,
                )
        today = Scan.objects.filter(
            requested_by=user, trigger=Scan.Trigger.MANUAL, queued_at__gte=now - timedelta(days=1)
        ).count()
        if today >= limits["SCANS_PER_USER_PER_DAY"]:
            raise ApiProblem(429, "daily_limit", "Daily assessment limit reached", f"You can run {limits['SCANS_PER_USER_PER_DAY']} assessments per 24 hours.")
        scan = Scan.objects.create(domain=domain, requested_by=user, hostname=domain.hostname, queued_at=now)
    log_event("scan.queued", user=user, request=request, target=scan, hostname=domain.hostname)
    return scan


# --- worker -----------------------------------------------------------------------


def claim_next_scan(now=None) -> Scan | None:
    now = now or timezone.now()
    limits = settings.VERIHARDEN
    with transaction.atomic():
        scan = (
            Scan.objects.select_for_update(skip_locked=True)
            .filter(Q(status=Scan.Status.QUEUED) | Q(status=Scan.Status.RUNNING, locked_until__lt=now))
            .filter(attempts__lt=limits["SCAN_MAX_ATTEMPTS"])
            .order_by("queued_at")
            .first()
        )
        if scan is None:
            return None
        scan.status = Scan.Status.RUNNING
        scan.started_at = scan.started_at or now
        scan.locked_until = now + timedelta(seconds=limits["SCAN_LEASE_SECONDS"])
        scan.attempts += 1
        scan.save(update_fields=["status", "started_at", "locked_until", "attempts"])
        return scan


def fail_stuck_scans(now=None) -> int:
    now = now or timezone.now()
    return Scan.objects.filter(
        status=Scan.Status.RUNNING, locked_until__lt=now, attempts__gte=settings.VERIHARDEN["SCAN_MAX_ATTEMPTS"]
    ).update(
        status=Scan.Status.FAILED,
        error_code="worker_timeout",
        error_detail="The assessment did not finish in time.",
        completed_at=now,
        locked_until=None,
    )


def _fail(scan: Scan, code: str, detail: str, evidence: dict | None = None) -> Scan:
    scan.status = Scan.Status.FAILED
    scan.error_code = code[:64]
    scan.error_detail = detail[:500]
    scan.completed_at = timezone.now()
    scan.locked_until = None
    if evidence:
        scan.metadata = {**(scan.metadata or {}), "failure_evidence": evidence}
    scan.save(update_fields=["status", "error_code", "error_detail", "completed_at", "locked_until", "metadata"])
    log.info("Scan %s failed: %s", scan.pk, code)
    return scan


def execute_scan(scan: Scan) -> Scan:
    scan = _execute(scan)
    if scan.trigger == Scan.Trigger.SCHEDULED:
        try:
            from .monitoring import after_scheduled_scan

            after_scheduled_scan(scan)
        except Exception:  # an alert problem must never stop the worker
            log.exception("Monitoring follow-up failed for scan %s", scan.pk)
    return scan


def _execute(scan: Scan) -> Scan:
    domain = Domain.objects.get(pk=scan.domain_id)
    if domain.deleted_at is not None:
        return _fail(scan, "domain_deleted", "The domain was removed before the assessment ran.")
    try:
        if not recheck_ownership(domain):
            return _fail(
                scan,
                "ownership_lapsed",
                "The _veriharden TXT record is no longer published, so ownership must be verified again before assessing.",
            )
    except DnsLookupError:
        return _fail(scan, "ownership_check_failed", "The ownership record could not be looked up. Try again shortly.")
    try:
        report = run_assessment(scan.hostname, get_scan_context())
    except AssessmentError as exc:
        return _fail(scan, exc.code, exc.message, exc.evidence)
    except Exception:
        log.exception("Assessment crashed for scan %s", scan.pk)
        return _fail(scan, "internal_error", "The assessment failed unexpectedly. The error has been logged.")
    persist_report(scan, report)
    return scan


def persist_report(scan: Scan, report) -> None:
    kb = load_knowledge_base()
    rows = [
        CheckResult(
            scan=scan,
            check_id=result.check_id,
            category=str(result.category),
            subject=result.subject,
            fingerprint=result.fingerprint,
            status=str(result.status),
            severity=str(result.severity),
            title=result.title,
            summary=result.summary,
            evidence=result.evidence,
            remediation_version=kb[result.check_id].version if result.check_id in kb else 0,
            observed_at=result.observed_at,
        )
        for result in report.results
    ]
    with transaction.atomic():
        CheckResult.objects.bulk_create(rows)
        scan.status = Scan.Status.COMPLETED
        scan.score = report.score.score
        scan.score_complete = report.score.complete
        scan.resolved_ips = {"a": list(report.addresses.ipv4), "aaaa": list(report.addresses.ipv6)}
        scan.metadata = {**(scan.metadata or {}), "connections": report.connections, "deductions": report.score.deductions}
        scan.engine_version = report.engine_version
        scan.ruleset_version = report.ruleset_version
        scan.completed_at = timezone.now()
        scan.locked_until = None
        scan.error_code = ""
        scan.error_detail = ""
        scan.save()
        update_finding_states(scan, rows)


def update_finding_states(scan: Scan, rows: list[CheckResult]) -> None:
    states = {s.fingerprint: s for s in FindingState.objects.select_for_update().filter(domain_id=scan.domain_id)}
    for row in rows:
        state = states.get(row.fingerprint)
        current = state.state if state else None
        new = lifecycle.next_state(current, row.status)
        if state is None:
            if new is None:
                continue
            states[row.fingerprint] = FindingState.objects.create(
                domain_id=scan.domain_id,
                fingerprint=row.fingerprint,
                check_id=row.check_id,
                subject=row.subject,
                title=row.title,
                severity=row.severity,
                state=new,
                first_seen_scan=scan,
                last_seen_scan=scan,
            )
            continue
        changed: list[str] = []
        if row.status in lifecycle.FINDING_STATUSES:
            state.last_seen_scan = scan
            state.severity = row.severity
            state.title = row.title
            changed += ["last_seen_scan", "severity", "title"]
        if new != current:
            state.state = new
            changed.append("state")
            if new == lifecycle.RESOLVED:
                state.resolved_by_scan = scan
                changed.append("resolved_by_scan")
            elif new == lifecycle.REOPENED:
                state.resolved_by_scan = None
                changed.append("resolved_by_scan")
        if changed:
            state.save(update_fields=[*changed, "updated_at"])


# --- user actions on findings -----------------------------------------------------


def change_finding_state(user, domain: Domain, fingerprint: str, requested: str, note: str, request=None) -> FindingState:
    state = FindingState.objects.filter(domain=domain, fingerprint=fingerprint).first()
    if state is None:
        raise ApiProblem(404, "not_found", "Finding not found")
    try:
        new = lifecycle.manual_transition(state.state, requested)
    except lifecycle.InvalidTransition as exc:
        raise ApiProblem(422, "invalid_transition", "That change is not allowed", str(exc)) from None
    if new == lifecycle.ACCEPTED_RISK and not note.strip():
        raise ApiProblem(422, "note_required", "Explain why this risk is accepted", errors=[{"field": "note", "message": "Required."}])
    state.state = new
    state.note = note.strip()[:500] if new == lifecycle.ACCEPTED_RISK else ""
    state.save(update_fields=["state", "note", "updated_at"])
    log_event("finding.state_changed", user=user, request=request, target=state, new_state=new, check_id=state.check_id)
    return state
