"""Create, list, revoke and open read-only share links."""

from __future__ import annotations

import hashlib
import re
import secrets
from datetime import timedelta

from django.db.models import F
from django.utils import timezone

from api.errors import ApiProblem
from apps.audit.services import log_event
from apps.domains.models import Domain
from apps.scans.models import Scan

from .models import ShareLink

TOKEN_BYTES = 24  # 32 URL-safe characters, 192 bits of randomness
TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9_-]{32}$")
EXPIRY_DAYS = (1, 7, 30, 90)
MAX_ACTIVE_PER_DOMAIN = 20


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def new_token() -> str:
    token = secrets.token_urlsafe(TOKEN_BYTES)
    assert TOKEN_PATTERN.match(token)
    return token


def _completed_scan(domain: Domain, scan_id) -> Scan:
    scan = domain.scans.filter(pk=scan_id, status=Scan.Status.COMPLETED).first()
    if scan is None:
        raise ApiProblem(404, "not_found", "Only completed assessments of this domain can be shared.")
    return scan


def create_share(
    user,
    domain: Domain,
    *,
    kind: str,
    scan_id=None,
    base_id=None,
    target_id=None,
    expires_in_days: int = 30,
    label: str = "",
    request=None,
) -> tuple[ShareLink, str]:
    if expires_in_days not in EXPIRY_DAYS:
        raise ApiProblem(422, "invalid_expiry", "Choose an expiry of 1, 7, 30 or 90 days.")
    now = timezone.now()
    active = ShareLink.objects.filter(domain=domain, revoked_at__isnull=True, expires_at__gt=now).count()
    if active >= MAX_ACTIVE_PER_DOMAIN:
        raise ApiProblem(409, "share_limit", "Too many active links", "Revoke a link you no longer need first.")
    base = None
    if kind == ShareLink.Kind.SCAN:
        if scan_id is None:
            raise ApiProblem(422, "scan_required", "Choose the assessment to share.")
        scan = _completed_scan(domain, scan_id)
    elif kind == ShareLink.Kind.COMPARISON:
        if base_id is None or target_id is None or base_id == target_id:
            raise ApiProblem(422, "two_scans_required", "Choose two different assessments to compare.")
        base, scan = _completed_scan(domain, base_id), _completed_scan(domain, target_id)
        if base.completed_at and scan.completed_at and base.completed_at > scan.completed_at:
            base, scan = scan, base  # always older -> newer, as in the comparison page
    else:
        raise ApiProblem(422, "invalid_kind", "Unknown kind of share link.")
    token = new_token()
    link = ShareLink.objects.create(
        domain=domain,
        created_by=user,
        kind=kind,
        scan=scan,
        base_scan=base,
        token_hash=hash_token(token),
        token_hint=token[-4:],
        label=label.strip()[:100],
        created_at=now,
        expires_at=now + timedelta(days=expires_in_days),
    )
    log_event("share.created", user=user, request=request, target=link, kind=kind, expires_in_days=expires_in_days)
    return link, token


def links_for_user(user, domain_id=None):
    links = ShareLink.objects.select_related("domain").filter(domain__user=user, domain__deleted_at__isnull=True)
    if domain_id is not None:
        links = links.filter(domain_id=domain_id)
    return links


def revoke_share(user, share_id, request=None) -> None:
    link = links_for_user(user).filter(pk=share_id).first()
    if link is None:
        raise ApiProblem(404, "not_found", "Link not found")
    if link.revoked_at is None:
        link.revoked_at = timezone.now()
        link.save(update_fields=["revoked_at"])
        log_event("share.revoked", user=user, request=request, target=link)


def open_share(token: str, *, count_view: bool) -> ShareLink | None:
    """The link for a token, or None. Invalid, unknown, expired and revoked
    links, and links to removed domains, all look the same to the caller."""
    if not TOKEN_PATTERN.match(token or ""):
        return None
    link = (
        ShareLink.objects.select_related("domain", "scan", "base_scan")
        .filter(token_hash=hash_token(token))
        .first()
    )
    if link is None or not link.is_active or link.domain.deleted_at is not None:
        return None
    if link.scan.status != Scan.Status.COMPLETED:
        return None
    if count_view:
        ShareLink.objects.filter(pk=link.pk).update(view_count=F("view_count") + 1, last_viewed_at=timezone.now())
    return link
