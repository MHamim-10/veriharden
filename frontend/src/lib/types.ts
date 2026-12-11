// Shapes returned by the VeriHarden API (/api/v1).

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type ResultStatus = "pass" | "fail" | "warn" | "error" | "not_applicable";
export type ScanStatus = "queued" | "running" | "completed" | "failed";
export type DomainStatus = "pending" | "verified" | "lapsed";
export type FindingLifecycle = "open" | "resolved" | "reopened" | "accepted_risk";
export type Change = "resolved" | "regressed" | "new" | "persisting" | "unverified" | "unchanged";
export type MonitoringFrequency = "off" | "daily" | "weekly" | "monthly";

export interface User {
  id: string;
  email: string;
  email_verified: boolean;
  date_joined: string;
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface Scan {
  id: string;
  domain_id: string;
  hostname: string;
  status: ScanStatus;
  trigger: "manual" | "scheduled";
  score: number | null;
  score_complete: boolean;
  queued_at: string;
  started_at: string | null;
  completed_at: string | null;
  error_code: string;
  error_detail: string;
  engine_version: string;
  ruleset_version: string;
}

export interface ScanDetail extends Scan {
  resolved_ips: { a: string[]; aaaa: string[] };
  findings_by_severity: SeverityCounts;
  status_counts: Record<string, number>;
  deductions: Record<string, number>;
  scope_statement: string;
}

export interface Challenge {
  record_type: string;
  record_name: string;
  record_value: string;
  expires_at: string;
  verified_at: string | null;
  expired: boolean;
}

export interface Domain {
  id: string;
  hostname: string;
  status: DomainStatus;
  verified_at: string | null;
  last_verified_at: string | null;
  created_at: string;
  latest_scan: Scan | null;
  latest_completed_scan: Scan | null;
  open_findings: SeverityCounts;
  monitoring: { frequency: MonitoringFrequency; alerts: boolean; next_scheduled_at: string | null };
}

export interface DomainDetail extends Domain {
  authorization_attested_at: string;
  challenge: Challenge | null;
}

export interface VerifyResult {
  verified: boolean;
  record_name: string;
  expected_value: string;
  observed_values: string[];
  domain: DomainDetail;
}

export interface Remediation {
  check_id: string;
  version: number;
  title: string;
  description: string;
  risk: string;
  fix_summary: string;
  steps: string[];
  caution: string;
  snippets: Record<string, string>;
  references: string[];
}

export interface CheckResult {
  id: string;
  check_id: string;
  category: string;
  subject: string;
  fingerprint: string;
  status: ResultStatus;
  severity: Severity;
  title: string;
  summary: string;
  evidence: Record<string, unknown>;
  observed_at: string;
  remediation_version: number;
  remediation: Remediation | null;
}

export interface FindingState {
  fingerprint: string;
  check_id: string;
  subject: string;
  title: string;
  severity: Severity;
  state: FindingLifecycle;
  note: string;
  updated_at: string;
  first_seen_scan_id: string | null;
  last_seen_scan_id: string | null;
  resolved_by_scan_id: string | null;
}

export interface ComparisonEntry {
  fingerprint: string;
  check_id: string;
  title: string;
  subject: string;
  category: string;
  change: Change;
  base_status: ResultStatus | null;
  target_status: ResultStatus | null;
  base_severity: Severity | null;
  target_severity: Severity | null;
  base_summary: string | null;
  target_summary: string | null;
}

export interface ComparisonSide {
  id?: string;
  score: number | null;
  score_complete: boolean;
  completed_at: string | null;
}

export interface Comparison {
  hostname: string;
  base: Scan;
  target: Scan;
  score_delta: number | null;
  summary: Record<Change, number>;
  entries: ComparisonEntry[];
}

export interface ShareLink {
  id: string;
  domain_id: string;
  hostname: string;
  kind: "scan" | "comparison";
  scan_id: string;
  base_scan_id: string | null;
  label: string;
  token_hint: string;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
  active: boolean;
  view_count: number;
  last_viewed_at: string | null;
}

export interface ShareCreated extends ShareLink {
  token: string;
  path: string;
}

export interface PublicScan {
  hostname: string;
  status: ScanStatus;
  score: number | null;
  score_complete: boolean;
  started_at: string | null;
  completed_at: string | null;
  engine_version: string;
  ruleset_version: string;
  resolved_ips: { a: string[]; aaaa: string[] };
  findings_by_severity: SeverityCounts;
  status_counts: Record<string, number>;
  deductions: Record<string, number>;
  scope_statement: string;
}

export interface PublicScanRef extends ComparisonSide {
  engine_version: string;
  ruleset_version: string;
}

export interface KevItem {
  cve: string;
  vendor: string;
  product: string;
  name: string;
  added: string;
  due: string;
  ransomware: boolean;
  description: string;
  action: string;
}

export interface NewsItem {
  title: string;
  link: string;
  published: string | null;
}

export interface ThreatSource {
  id: string;
  name: string;
  home: string;
  kind: string;
  ok: boolean;
  fetched_at: string | null;
}

export interface ThreatOverview {
  updated_at: string | null;
  sources: ThreatSource[];
  kev: { total: number; catalog_version: string; fetched_at: string | null; items: KevItem[] } | null;
  advisories: { name: string; home: string; fetched_at: string | null; items: NewsItem[] } | null;
  news: { id: string; name: string; home: string; fetched_at: string | null; items: NewsItem[] }[];
}

export interface RelevantThreat {
  product: string;
  kev_count: number;
  ransomware_count: number;
  newest: { cve: string; name: string; added: string; ransomware: boolean }[];
  sites: { domain_id: string; hostname: string; scan_id: string; software: string }[];
}

export interface SharedReport {
  kind: "scan" | "comparison";
  hostname: string;
  shared_at: string;
  expires_at: string;
  scan: PublicScan | null;
  results: CheckResult[] | null;
  comparison: {
    base: PublicScanRef;
    target: PublicScanRef;
    score_delta: number | null;
    summary: Record<Change, number>;
    entries: ComparisonEntry[];
  } | null;
}

export interface ScorePoint {
  scan_id: string;
  domain_id: string;
  hostname: string;
  score: number | null;
  score_complete: boolean;
  completed_at: string | null;
}

export interface Dashboard {
  domains_total: number;
  domains_verified: number;
  average_score: number | null;
  open_findings: SeverityCounts;
  accepted_risks: number;
  resolved_findings: number;
  scans_last_24h: number;
  daily_scan_limit: number;
  latest_scores: ScorePoint[];
  score_history: ScorePoint[];
  recent_scans: Scan[];
}

export interface Problem {
  type?: string;
  title: string;
  status?: number;
  code: string;
  detail?: string;
  request_id?: string | null;
  errors?: { field: string; message: string }[];
  retry_after?: number;
}
