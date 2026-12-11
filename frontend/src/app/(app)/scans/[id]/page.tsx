"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";

import { ScanStatusBadge } from "@/components/badges";
import { ResultsBreakdown, ScoreSummary } from "@/components/scan-results";
import { SharePanel } from "@/components/share-panel";
import { Alert, ButtonLink, Card, EmptyState, Loading, PageHeader, Spinner } from "@/components/ui";
import { ApiError, api, errorMessage } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import type { CheckResult, Scan, ScanDetail } from "@/lib/types";

const FAILURE_HELP: Record<string, string> = {
  ownership_lapsed: "Publish the verification TXT record again from the domain page, re-verify, then run a new assessment.",
  blocked_address: "The hostname points (at least partly) to a private or reserved address. Only fully public hostnames can be assessed.",
  dns_no_addresses: "The hostname has no A or AAAA records. Check the DNS configuration for this name.",
  dns_error: "DNS could not be queried. Try again in a few minutes.",
  ownership_check_failed: "Try again in a few minutes.",
};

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
        <Card className="flex items-center gap-4 p-6">
          <Spinner className="h-6 w-6 text-brand-700" />
          <div>
            <p className="font-medium text-slate-900">{scan.status === "queued" ? "Waiting for the scanner" : "Assessment in progress"}</p>
            <p className="mt-1 text-sm text-slate-600">
              Re-checking DNS ownership, then checking HTTPS, TLS versions, headers, cookies and DNS records. This usually takes under a minute.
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
        description={
          <>
            {scan.trigger === "scheduled" ? "Scheduled assessment" : "Assessment"} completed {formatDateTime(scan.completed_at)}, with engine{" "}
            {scan.engine_version} and rules {scan.ruleset_version}.
          </>
        }
        action={
          <>
            {previous && (
              <ButtonLink href={`/domains/${scan.domain_id}/compare?base=${previous.id}&target=${scan.id}`} variant="secondary">
                Compare with previous
              </ButtonLink>
            )}
            <SharePanel target={{ kind: "scan", domainId: scan.domain_id, scanId: scan.id }} />
            <a
              href={`/api/v1/scans/${scan.id}/report.pdf`}
              className="inline-flex items-center rounded-md bg-brand-700 px-3.5 py-2 text-sm font-medium text-white hover:bg-brand-800"
            >
              Download PDF report
            </a>
          </>
        }
      />

      <div className="mb-6">
        <ScoreSummary
          score={scan.score}
          complete={scan.score_complete}
          counts={scan.findings_by_severity}
          scope={scan.scope_statement}
          addresses={[...scan.resolved_ips.a, ...scan.resolved_ips.aaaa]}
        />
      </div>

      {!results ? <Loading label="Loading results" /> : <ResultsBreakdown results={results} />}
    </>
  );
}
