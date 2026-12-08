"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useMemo, useState } from "react";

import { ResultBadge, ScanStatusBadge, ScoreRing, SeverityBadge } from "@/components/badges";
import { CopyButton } from "@/components/copy-button";
import { Alert, ButtonLink, Card, CardHeader, EmptyState, Loading, PageHeader, Spinner, cx } from "@/components/ui";
import { ApiError, api, errorMessage } from "@/lib/api";
import { CATEGORY_LABEL, PLATFORM_LABEL, SEVERITIES, SEVERITY_LABEL, formatDateTime, severityRank } from "@/lib/format";
import type { CheckResult, Scan, ScanDetail } from "@/lib/types";

const FAILURE_HELP: Record<string, string> = {
  ownership_lapsed: "Publish the verification TXT record again from the domain page, re-verify, then run a new assessment.",
  blocked_address: "The hostname points (at least partly) to a private or reserved address. Only fully public hostnames can be assessed.",
  dns_no_addresses: "The hostname has no A or AAAA records. Check the DNS configuration for this name.",
  dns_error: "DNS could not be queried. Try again in a few minutes.",
  ownership_check_failed: "Try again in a few minutes.",
};

function Snippets({ snippets }: { snippets: Record<string, string> }) {
  const platforms = Object.keys(snippets);
  const [active, setActive] = useState(platforms[0]);
  if (platforms.length === 0) return null;
  const current = snippets[active] ?? "";
  return (
    <div className="rounded-md ring-1 ring-slate-200">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-2 py-1.5">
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
                platform === active ? "bg-white text-slate-900 shadow-sm ring-1 ring-slate-200" : "text-slate-600 hover:text-slate-900",
              )}
            >
              {PLATFORM_LABEL[platform] ?? platform}
            </button>
          ))}
        </div>
        <CopyButton text={current} />
      </div>
      <pre className="overflow-x-auto p-3 font-mono text-xs leading-relaxed text-slate-800">{current}</pre>
    </div>
  );
}

function ResultItem({ result }: { result: CheckResult }) {
  const [open, setOpen] = useState(false);
  const remediation = result.remediation;
  const isFinding = result.status === "fail" || result.status === "warn";
  return (
    <li className="px-5 py-3">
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
        <div className="mt-4 space-y-4 border-l-2 border-slate-200 pl-4 text-sm">
          {remediation && (
            <>
              <div>
                <h4 className="font-medium text-slate-900">What this checks</h4>
                <p className="mt-1 text-slate-700">{remediation.description}</p>
              </div>
              {isFinding && (
                <>
                  <div>
                    <h4 className="font-medium text-slate-900">Why it matters</h4>
                    <p className="mt-1 text-slate-700">{remediation.risk}</p>
                  </div>
                  <div>
                    <h4 className="font-medium text-slate-900">How to fix it</h4>
                    <p className="mt-1 text-slate-700">{remediation.fix_summary}</p>
                    {remediation.steps.length > 0 && (
                      <ol className="mt-2 list-decimal space-y-1 pl-5 text-slate-700">
                        {remediation.steps.map((step) => (
                          <li key={step}>{step}</li>
                        ))}
                      </ol>
                    )}
                  </div>
                  {remediation.caution && (
                    <Alert tone="warning" title="Before you change anything">
                      {remediation.caution}
                    </Alert>
                  )}
                  <Snippets snippets={remediation.snippets} />
                </>
              )}
            </>
          )}
          <div>
            <h4 className="font-medium text-slate-900">Evidence</h4>
            <p className="mt-1 text-xs text-slate-500">Recorded {formatDateTime(result.observed_at)}. Values come from the assessed site.</p>
            <pre className="mt-2 max-h-72 overflow-auto rounded-md bg-slate-900 p-3 font-mono text-xs leading-relaxed text-slate-100">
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
      <ul className="divide-y divide-slate-200">
        {results.map((r) => (
          <ResultItem key={r.id} result={r} />
        ))}
      </ul>
    </Card>
  );
}

export default function ScanPage() {
  const { id } = useParams<{ id: string }>();
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [results, setResults] = useState<CheckResult[] | null>(null);
  const [previous, setPrevious] = useState<Scan | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notFound, setNotFound] = useState(false);

  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    async function poll() {
      try {
        const detail = await api<ScanDetail>(`/scans/${id}`);
        if (cancelled) return;
        setScan(detail);
        if (detail.status === "queued" || detail.status === "running") {
          timer = setTimeout(poll, 2000);
          return;
        }
        if (detail.status === "completed") {
          const [rows, history] = await Promise.all([
            api<CheckResult[]>(`/scans/${id}/results`),
            api<Scan[]>(`/domains/${detail.domain_id}/scans`),
          ]);
          if (cancelled) return;
          setResults(rows);
          const older = history.find(
            (s) => s.status === "completed" && s.id !== detail.id && s.completed_at && detail.completed_at && s.completed_at < detail.completed_at,
          );
          setPrevious(older ?? null);
        }
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError && err.status === 404) setNotFound(true);
        else setError(errorMessage(err));
      }
    }

    void poll();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [id]);

  const groups = useMemo(() => {
    const rows = results ?? [];
    const findings = rows
      .filter((r) => r.status === "fail" || r.status === "warn")
      .sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || a.title.localeCompare(b.title));
    return {
      findings: findings.filter((r) => r.severity !== "info"),
      suggestions: findings.filter((r) => r.severity === "info"),
      passed: rows.filter((r) => r.status === "pass"),
      other: rows.filter((r) => r.status === "error" || r.status === "not_applicable"),
    };
  }, [results]);

  if (notFound) return <EmptyState title="Assessment not found" action={<ButtonLink href="/domains">Back to domains</ButtonLink>} />;
  if (error) return <Alert tone="error">{error}</Alert>;
  if (!scan) return <Loading label="Loading assessment" />;

  const breadcrumb = (
    <nav className="mb-2 text-sm text-slate-500">
      <Link href="/domains" className="hover:underline">
        Domains
      </Link>{" "}
      /{" "}
      <Link href={`/domains/${scan.domain_id}`} className="hover:underline">
        {scan.hostname}
      </Link>{" "}
      / Assessment
    </nav>
  );

  if (scan.status === "queued" || scan.status === "running") {
    return (
      <>
        {breadcrumb}
        <PageHeader title={`Assessing ${scan.hostname}`} />
        <Card className="flex items-center gap-4 p-6" >
          <Spinner className="h-6 w-6 text-brand-700" />
          <div>
            <p className="font-medium text-slate-900">{scan.status === "queued" ? "Waiting for the scanner" : "Assessment in progress"}</p>
            <p className="mt-1 text-sm text-slate-600">
              Re-checking DNS ownership, then checking HTTPS, headers, cookies and DNS records. This usually takes under a minute.
            </p>
          </div>
        </Card>
      </>
    );
  }

  if (scan.status === "failed") {
    return (
      <>
        {breadcrumb}
        <PageHeader title={`Assessment of ${scan.hostname}`} description={formatDateTime(scan.queued_at)} action={<ScanStatusBadge status="failed" />} />
        <Alert tone="error" title="The assessment could not be completed">
          <p>{scan.error_detail}</p>
          {FAILURE_HELP[scan.error_code] && <p className="mt-2">{FAILURE_HELP[scan.error_code]}</p>}
        </Alert>
        <div className="mt-4">
          <ButtonLink href={`/domains/${scan.domain_id}`} variant="secondary">
            Back to {scan.hostname}
          </ButtonLink>
        </div>
      </>
    );
  }

  return (
    <>
      {breadcrumb}
      <PageHeader
        title={`Assessment of ${scan.hostname}`}
        description={`Completed ${formatDateTime(scan.completed_at)} · engine ${scan.engine_version} · rules ${scan.ruleset_version}`}
        action={
          <>
            {previous && (
              <ButtonLink href={`/domains/${scan.domain_id}/compare?base=${previous.id}&target=${scan.id}`} variant="secondary">
                Compare with previous
              </ButtonLink>
            )}
            <a
              href={`/api/v1/scans/${scan.id}/report.pdf`}
              className="inline-flex items-center rounded-md bg-brand-700 px-3.5 py-2 text-sm font-medium text-white hover:bg-brand-800"
            >
              Download PDF report
            </a>
          </>
        }
      />

      <Card className="mb-6 flex flex-col gap-6 p-6 sm:flex-row sm:items-center">
        <ScoreRing score={scan.score} incomplete={!scan.score_complete} />
        <div className="flex-1 space-y-3">
          <dl className="grid grid-cols-5 gap-2 text-center sm:max-w-md">
            {SEVERITIES.map((s) => (
              <div key={s}>
                <dt className="text-xs text-slate-500">{SEVERITY_LABEL[s]}</dt>
                <dd className="text-lg font-semibold tabular-nums text-slate-900">{scan.findings_by_severity[s]}</dd>
              </div>
            ))}
          </dl>
          {!scan.score_complete && (
            <p className="text-sm text-amber-800">Some checks could not run, so this score is incomplete and is not used in score comparisons.</p>
          )}
          <p className="text-xs text-slate-500">{scan.scope_statement}</p>
          <p className="text-xs text-slate-500">
            Assessed addresses: {[...scan.resolved_ips.a, ...scan.resolved_ips.aaaa].join(", ") || "-"}
          </p>
        </div>
      </Card>

      {!results ? (
        <Loading label="Loading results" />
      ) : (
        <div className="space-y-6">
          {groups.findings.length === 0 && (
            <Alert tone="success" title="No findings">
              Every applicable check passed. Keep this report as evidence of the configuration on this date.
            </Alert>
          )}
          <ResultGroup title="Findings" description="Sorted by severity. Open a finding for the fix and the evidence." results={groups.findings} />
          <ResultGroup title="Suggestions" description="Optional hardening. These never lower the score." results={groups.suggestions} />
          <ResultGroup title="Passed" results={groups.passed} />
          <ResultGroup title="Not applicable or could not be checked" results={groups.other} />
          {Object.entries(CATEGORY_LABEL).length > 0 && (
            <p className="text-xs text-slate-500">
              Areas covered: {Object.values(CATEGORY_LABEL).join(", ")}. Cookies set after login are not visible to this assessment.
            </p>
          )}
        </div>
      )}
    </>
  );
}
