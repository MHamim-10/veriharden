"""Response and request shapes for scans, findings and comparisons."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from ninja import Field, Schema
from pydantic import ConfigDict


class SeverityCounts(Schema):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class ScanOut(Schema):
    id: UUID
    domain_id: UUID
    hostname: str
    status: str
    trigger: str
    score: int | None
    score_complete: bool
    queued_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    error_code: str
    error_detail: str
    engine_version: str
    ruleset_version: str


class ScanDetailOut(ScanOut):
    resolved_ips: dict[str, list[str]]
    findings_by_severity: SeverityCounts
    status_counts: dict[str, int]
    deductions: dict[str, float]
    scope_statement: str


class RemediationOut(Schema):
    check_id: str
    version: int
    title: str
    description: str
    risk: str
    fix_summary: str
    steps: list[str]
    caution: str
    snippets: dict[str, str]
    references: list[str]


class ResultOut(Schema):
    id: UUID
    check_id: str
    category: str
    subject: str
    fingerprint: str
    status: str
    severity: str
    title: str
    summary: str
    evidence: dict[str, Any]
    observed_at: datetime
    remediation_version: int
    remediation: RemediationOut | None


class FindingStateOut(Schema):
    fingerprint: str
    check_id: str
    subject: str
    title: str
    severity: str
    state: str
    note: str
    updated_at: datetime
    first_seen_scan_id: UUID | None
    last_seen_scan_id: UUID | None
    resolved_by_scan_id: UUID | None


class FindingUpdateIn(Schema):
    model_config = ConfigDict(extra="forbid")
    state: Literal["accepted_risk", "open"]
    note: str = Field(default="", max_length=500)


class ComparisonEntryOut(Schema):
    fingerprint: str
    check_id: str
    title: str
    subject: str
    category: str
    change: str
    base_status: str | None
    target_status: str | None
    base_severity: str | None
    target_severity: str | None
    base_summary: str | None
    target_summary: str | None


class ComparisonOut(Schema):
    hostname: str
    base: ScanOut
    target: ScanOut
    score_delta: int | None
    summary: dict[str, int]
    entries: list[ComparisonEntryOut]


class ScorePointOut(Schema):
    scan_id: UUID
    domain_id: UUID
    hostname: str
    score: int | None
    score_complete: bool
    completed_at: datetime | None


class DashboardOut(Schema):
    domains_total: int
    domains_verified: int
    average_score: float | None
    open_findings: SeverityCounts
    accepted_risks: int
    resolved_findings: int
    scans_last_24h: int
    daily_scan_limit: int
    latest_scores: list[ScorePointOut]
    score_history: list[ScorePointOut]
    recent_scans: list[ScanOut]
