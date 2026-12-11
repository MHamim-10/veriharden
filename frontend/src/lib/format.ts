import type { Change, FindingLifecycle, ResultStatus, Severity } from "./types";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export const STATUS_LABEL: Record<ResultStatus, string> = {
  pass: "Pass",
  fail: "Fail",
  warn: "Warning",
  error: "Could not check",
  not_applicable: "Not applicable",
};

export const CHANGE_LABEL: Record<Change, string> = {
  resolved: "Resolved",
  regressed: "Regressed",
  new: "New",
  persisting: "Still present",
  unverified: "Not verified",
  unchanged: "Unchanged",
};

export const LIFECYCLE_LABEL: Record<FindingLifecycle, string> = {
  open: "Open",
  reopened: "Reopened",
  resolved: "Resolved",
  accepted_risk: "Accepted risk",
};

export const CATEGORY_LABEL: Record<string, string> = {
  tls: "HTTPS & certificate",
  http: "HTTP security headers",
  cookies: "Cookies",
  dns: "DNS & email",
  reputation: "Malware and blocklist reputation",
};

export const PLATFORM_LABEL: Record<string, string> = {
  nginx: "Nginx",
  apache: "Apache",
  cloudflare: "Cloudflare",
  dns: "DNS record",
  generic: "Other / framework",
};

export function formatDateTime(value: string | null | undefined): string {
  if (!value) return "-";
  const date = new Date(value);
  return date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function formatDate(value: string | null | undefined): string {
  if (!value) return "-";
  return new Date(value).toLocaleDateString(undefined, { dateStyle: "medium" });
}

export function timeAgo(value: string | null | undefined): string {
  if (!value) return "never";
  const seconds = Math.round((Date.now() - new Date(value).getTime()) / 1000);
  if (seconds < 60) return "just now";
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours} h ago`;
  const days = Math.round(hours / 24);
  return `${days} day${days === 1 ? "" : "s"} ago`;
}

export function severityRank(severity: Severity): number {
  return SEVERITIES.indexOf(severity);
}

export function scoreTone(score: number | null | undefined): "good" | "fair" | "poor" | "none" {
  if (score === null || score === undefined) return "none";
  if (score >= 85) return "good";
  if (score >= 60) return "fair";
  return "poor";
}
