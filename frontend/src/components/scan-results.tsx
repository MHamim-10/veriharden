"use client";

// Assessment results: the score summary and the grouped list of checks.
// Shared by the signed-in assessment page and the public share page.

import { useMemo, useState } from "react";

import { CATEGORY_LABEL, PLATFORM_LABEL, SEVERITIES, SEVERITY_LABEL, formatDateTime, severityRank } from "@/lib/format";
import type { CheckResult, SeverityCounts } from "@/lib/types";

import { ResultBadge, ScoreRing, SeverityBadge } from "./badges";
import { CopyButton } from "./copy-button";
import { Alert, Card, CardHeader, cx } from "./ui";

/** Guidance text marks literal values with backticks: show them as code. */
function Rich({ text }: { text: string }) {
  const parts = text.split("`");
  return (
    <>
      {parts.map((part, index) =>
        index % 2 === 1 ? (
          <code key={index} className="rounded bg-slate-100 px-1 py-0.5 font-mono text-[12.5px] text-ink">
            {part}
          </code>
        ) : (
          part
        ),
      )}
    </>
  );
}

function Snippets({ snippets }: { snippets: Record<string, string> }) {
  const platforms = Object.keys(snippets);
  const [active, setActive] = useState(platforms[0]);
  if (platforms.length === 0) return null;
  const current = snippets[active] ?? "";
  return (
    <div className="overflow-hidden rounded-lg ring-1 ring-line">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-slate-50 px-2 py-1.5">
        <div className="flex flex-wrap gap-1" role="tablist" aria-label="Configuration examples">
          {platforms.map((platform) => (
            <button
              key={platform}
              type="button"
              role="tab"
              aria-selected={platform === active}
              onClick={() => setActive(platform)}
              className={cx(
                "rounded px-2.5 py-1 text-xs font-medium",
                platform === active ? "bg-white text-slate-900 shadow-sm ring-1 ring-line" : "text-slate-600 hover:text-slate-900",
              )}
            >
              {PLATFORM_LABEL[platform] ?? platform}
            </button>
          ))}
        </div>
        <CopyButton text={current} />
      </div>
      <pre className="overflow-x-auto bg-white p-3 font-mono text-xs leading-relaxed text-slate-800">{current}</pre>
    </div>
  );
}

const SOURCE_LINKS: [string, string][] = [
  ["report", "Open the full report"],
  ["transparency_report", "Google Transparency Report"],
  ["reference", "Open the URLhaus record"],
];

/** Links to the third-party report behind a reputation result (https only). */
function SourceLinks({ evidence }: { evidence: Record<string, unknown> }) {
  const links = SOURCE_LINKS.filter(([key]) => typeof evidence[key] === "string" && String(evidence[key]).startsWith("https://"));
  if (links.length === 0) return null;
  return (
    <div className="flex flex-wrap gap-x-4 gap-y-1">
      {links.map(([key, label]) => (
        <a key={key} href={String(evidence[key])} target="_blank" rel="noopener noreferrer" className="font-medium text-brand-700 hover:underline">
          {label}
        </a>
      ))}
    </div>
  );
}

function ResultItem({ result }: { result: CheckResult }) {
  const [open, setOpen] = useState(false);
  const remediation = result.remediation;
  const isFinding = result.status === "fail" || result.status === "warn";
  return (
    <li className="px-5 py-3.5">
      <button type="button" onClick={() => setOpen((v) => !v)} aria-expanded={open} className="flex w-full items-start justify-between gap-4 text-left">
        <div className="min-w-0">
          <p className="text-sm font-medium text-slate-900">
            {result.title}
            {result.subject && <span className="font-normal text-slate-500"> ({result.subject})</span>}
          </p>
          <p className="mt-0.5 text-sm text-slate-600">{result.summary}</p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {isFinding && <SeverityBadge severity={result.severity} />}
          <ResultBadge status={result.status} />
          <svg viewBox="0 0 20 20" className={cx("h-4 w-4 text-slate-400 transition-transform", open && "rotate-180")} aria-hidden="true">
            <path d="m5 8 5 5 5-5" fill="none" stroke="currentColor" strokeWidth="1.8" />
          </svg>
        </div>
      </button>
      {open && (
        <div className="mt-4 space-y-4 border-l-2 border-brand-100 pl-4 text-sm">
          {remediation && (
            <>
              <div>
                <h4 className="font-medium text-slate-900">What this checks</h4>
                <p className="mt-1 text-slate-700">
                  <Rich text={remediation.description} />
                </p>
              </div>
              {isFinding && (
                <>
                  <div>
                    <h4 className="font-medium text-slate-900">Why it matters</h4>
                    <p className="mt-1 text-slate-700">
                      <Rich text={remediation.risk} />
                    </p>
                  </div>
                  <div>
                    <h4 className="font-medium text-slate-900">How to fix it</h4>
                    <p className="mt-1 text-slate-700">
                      <Rich text={remediation.fix_summary} />
                    </p>
                    {remediation.steps.length > 0 && (
                      <ol className="mt-2 list-decimal space-y-1 pl-5 text-slate-700">
                        {remediation.steps.map((step) => (
                          <li key={step}>
                            <Rich text={step} />
                          </li>
                        ))}
                      </ol>
                    )}
                  </div>
                  {remediation.caution && (
                    <Alert tone="warning" title="Before you change anything">
                      <Rich text={remediation.caution} />
                    </Alert>
                  )}
                  <Snippets snippets={remediation.snippets} />
                </>
              )}
            </>
          )}
          <SourceLinks evidence={result.evidence} />
          <div>
            <h4 className="font-medium text-slate-900">Evidence</h4>
            <p className="mt-1 text-xs text-slate-500">Recorded {formatDateTime(result.observed_at)}. Values come from the assessed site.</p>
            <pre className="mt-2 max-h-72 overflow-auto rounded-lg bg-ink p-3 font-mono text-xs leading-relaxed text-slate-100">
              {JSON.stringify(result.evidence, null, 2)}
            </pre>
          </div>
          {remediation && remediation.references.length > 0 && (
            <div>
              <h4 className="font-medium text-slate-900">References</h4>
              <ul className="mt-1 space-y-1">
                {remediation.references.map((url) => (
                  <li key={url}>
                    <a href={url} target="_blank" rel="noopener noreferrer" className="break-all text-brand-700 hover:underline">
                      {url}
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </li>
  );
}

function ResultGroup({ title, description, results }: { title: string; description?: string; results: CheckResult[] }) {
  if (results.length === 0) return null;
  return (
    <Card>
      <CardHeader title={`${title} (${results.length})`} description={description} />
      <ul className="divide-y divide-slate-100">
        {results.map((r) => (
          <ResultItem key={r.id} result={r} />
        ))}
      </ul>
    </Card>
  );
}

function reputationSummary(rows: CheckResult[]): { label: string; tone: string } {
  const listed = rows.filter((r) => r.status === "fail").length;
  const flagged = rows.filter((r) => r.status === "warn" && r.severity !== "info").length;
  const configured = rows.filter((r) => !(r.status === "not_applicable" && r.summary.includes("not configured")));
  if (listed) return { label: `Listed by ${listed} service${listed === 1 ? "" : "s"}`, tone: "bg-red-50 text-red-800 ring-red-300" };
  if (flagged) return { label: "Flagged: check the details", tone: "bg-amber-50 text-amber-800 ring-amber-300" };
  if (configured.length === 0) return { label: "Not configured", tone: "bg-slate-50 text-slate-600 ring-slate-300" };
  if (configured.every((r) => r.status === "pass")) return { label: "No listings found", tone: "bg-emerald-50 text-emerald-800 ring-emerald-300" };
  return { label: "Partly checked", tone: "bg-slate-50 text-slate-700 ring-slate-300" };
}

const REPUTATION_ORDER = ["rep-safe-browsing", "rep-virustotal", "rep-urlhaus"];

function ReputationPanel({ rows: unsorted }: { rows: CheckResult[] }) {
  const rows = [...unsorted].sort((a, b) => REPUTATION_ORDER.indexOf(a.check_id) - REPUTATION_ORDER.indexOf(b.check_id));
  const summary = reputationSummary(rows);
  return (
    <Card>
      <CardHeader
        title="Malware and blocklist reputation"
        description="Whether well-known security services list this hostname for malware or phishing. Only the hostname is sent to Google Safe Browsing, VirusTotal and URLhaus. Reported separately: these lookups never change the score."
        action={<span className={cx("rounded-full px-2.5 py-1 text-xs font-medium ring-1 ring-inset", summary.tone)}>{summary.label}</span>}
      />
      <ul className="divide-y divide-line">
        {rows.map((r) => (
          <ResultItem key={r.id} result={r} />
        ))}
      </ul>
    </Card>
  );
}

export function ResultsBreakdown({ results: allResults }: { results: CheckResult[] }) {
  const reputation = useMemo(() => allResults.filter((r) => r.category === "reputation"), [allResults]);
  const results = useMemo(() => allResults.filter((r) => r.category !== "reputation"), [allResults]);
  const groups = useMemo(() => {
    const findings = results
      .filter((r) => r.status === "fail" || r.status === "warn")
      .sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || a.title.localeCompare(b.title));
    return {
      findings: findings.filter((r) => r.severity !== "info"),
      suggestions: findings.filter((r) => r.severity === "info"),
      passed: results.filter((r) => r.status === "pass"),
      other: results.filter((r) => r.status === "error" || r.status === "not_applicable"),
    };
  }, [results]);

  return (
    <div className="space-y-6">
      {reputation.length > 0 && <ReputationPanel rows={reputation} />}
      {groups.findings.length === 0 && (
        <Alert tone="success" title="No findings">
          Every applicable check passed. Keep this report as evidence of the configuration on this date.
        </Alert>
      )}
      <ResultGroup title="Findings" description="Sorted by severity. Open a finding for the fix and the evidence." results={groups.findings} />
      <ResultGroup title="Suggestions" description="Optional hardening. These never lower the score." results={groups.suggestions} />
      <ResultGroup title="Passed" results={groups.passed} />
      <ResultGroup title="Not applicable or could not be checked" results={groups.other} />
      <p className="text-xs text-slate-500">
        Areas covered: {Object.values(CATEGORY_LABEL).join(", ")}. Cookies set after login are not visible to this assessment, and a
        clean reputation result does not prove a site is free of malware.
      </p>
    </div>
  );
}

export function ScoreSummary({
  score,
  complete,
  counts,
  scope,
  addresses,
}: {
  score: number | null;
  complete: boolean;
  counts: SeverityCounts;
  scope: string;
  addresses: string[];
}) {
  return (
    <Card className="flex flex-col gap-6 p-6 sm:flex-row sm:items-center">
      <ScoreRing score={score} incomplete={!complete} />
      <div className="flex-1 space-y-3">
        <dl className="grid grid-cols-5 gap-2 text-center sm:max-w-md">
          {SEVERITIES.map((s) => (
            <div key={s} className="rounded-lg bg-slate-50 py-2">
              <dt className="text-xs text-slate-500">{SEVERITY_LABEL[s]}</dt>
              <dd className="text-lg font-semibold tabular-nums text-slate-900">{counts[s]}</dd>
            </div>
          ))}
        </dl>
        {!complete && (
          <p className="text-sm text-amber-800">Some checks could not run, so this score is incomplete and is not used in score comparisons.</p>
        )}
        <p className="text-xs leading-relaxed text-slate-500">{scope}</p>
        <p className="text-xs text-slate-500">Assessed addresses: {addresses.join(", ") || "-"}</p>
      </div>
    </Card>
  );
}
