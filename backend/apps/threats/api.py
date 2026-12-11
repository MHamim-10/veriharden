"""Threat watch: /api/v1/threats (public) and /api/v1/threats/relevant (signed in)."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from ninja import Router, Schema

from apps.core import ratelimit
from apps.core.clientip import client_ip

from . import services

router = Router(tags=["threats"])


class SourceOut(Schema):
    id: str
    name: str
    home: str
    kind: str
    ok: bool
    fetched_at: datetime | None


class ThreatOverviewOut(Schema):
    updated_at: datetime | None
    sources: list[SourceOut]
    kev: dict[str, Any] | None
    advisories: dict[str, Any] | None
    news: list[dict[str, Any]]


class KevRef(Schema):
    cve: str
    name: str
    added: str
    ransomware: bool


class SiteRef(Schema):
    domain_id: UUID
    hostname: str
    scan_id: UUID
    software: str


class RelevantOut(Schema):
    product: str
    kev_count: int
    ransomware_count: int
    newest: list[KevRef]
    sites: list[SiteRef]


@router.get("", response=ThreatOverviewOut, auth=None)
def overview(request):
    ratelimit.hit("threats:view", client_ip(request) or "unknown", limit=240, window=3600)
    return services.threat_overview()


@router.get("/relevant", response=list[RelevantOut])
def relevant(request):
    return services.relevant_for_user(request.auth)
