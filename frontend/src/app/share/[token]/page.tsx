"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";

import { ComparisonView } from "@/components/comparison-view";
import { Logo } from "@/components/logo";
import { ResultsBreakdown, ScoreSummary } from "@/components/scan-results";
import { Alert, Loading } from "@/components/ui";
import { ApiError, api, errorMessage } from "@/lib/api";
import { formatDate, formatDateTime } from "@/lib/format";
import type { SharedReport } from "@/lib/types";

function Frame({ children }: { children: React.ReactNode }) {
  return (
    <div className="min-h-screen">
      <header className="bg-ink">
        <div className="mx-auto flex h-14 max-w-6xl items-center justify-between gap-4 px-4">
          <Logo inverted />
          <Link href="/register" className="text-sm font-medium text-brand-100 hover:text-white hover:underline">
            Assess your own site, free
          </Link>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-4 py-8">{children}</main>
    </div>
  );
}

export default function SharedReportPage() {
  const { token } = useParams<{ token: string }>();
  const [report, setReport] = useState<SharedReport | null>(null);
  const [missing, setMissing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    api<SharedReport>(`/shared/${encodeURIComponent(token)}`)
      .then((data) => !cancelled && setReport(data))
      .catch((err) => {
        if (cancelled) return;
        if (err instanceof ApiError && err.status === 404) setMissing(true);
        else setError(errorMessage(err));
      });
    return () => {
      cancelled = true;
    };
  }, [token]);

  if (missing) {
    return (
      <Frame>
        <div className="mx-auto max-w-lg py-10">
          <Alert tone="warning" title="This link does not work">
            It may have expired or been revoked by the person who shared it. Ask them for a new link.
          </Alert>
        </div>
      </Frame>
    );
  }
  if (error) {
    return (
      <Frame>
        <Alert tone="error">{error}</Alert>
      </Frame>
    );
  }
  if (!report) {
    return (
      <Frame>
        <Loading label="Loading the shared report" />
      </Frame>
    );
  }

  const pdf = `/api/v1/shared/${encodeURIComponent(token)}/report.pdf`;
  const banner = (
    <div className="mb-6 flex flex-wrap items-center justify-between gap-3 rounded-xl bg-brand-50 px-4 py-3 text-sm text-brand-900 ring-1 ring-brand-100">
      <p>
        <strong className="font-semibold">Read-only shared report.</strong> Shared {formatDate(report.shared_at)} by the owner of{" "}
        {report.hostname}, who verified control of it through DNS. Link valid until {formatDate(report.expires_at)}.
      </p>
      <a href={pdf} className="inline-flex items-center rounded-md bg-brand-700 px-3 py-1.5 text-sm font-medium text-white hover:bg-brand-800">
        Download PDF
      </a>
    </div>
  );

  if (report.kind === "comparison" && report.comparison) {
    const c = report.comparison;
    return (
      <Frame>
        {banner}
        <h1 className="display text-[28px] leading-tight text-ink">Remediation proof for {report.hostname}</h1>
        <p className="mb-6 mt-1 text-sm text-slate-600">
          {formatDateTime(c.base.completed_at)} compared with {formatDateTime(c.target.completed_at)}. A finding counts as resolved only when the
          later assessment recorded a passing result for the same check.
        </p>
        <ComparisonView base={c.base} target={c.target} scoreDelta={c.score_delta} summary={c.summary} entries={c.entries} />
      </Frame>
    );
  }

  const scan = report.scan;
  if (!scan || !report.results) {
    return (
      <Frame>
        <Alert tone="error">This report could not be displayed.</Alert>
      </Frame>
    );
  }
  return (
    <Frame>
      {banner}
      <h1 className="display text-[28px] leading-tight text-ink">Assessment of {report.hostname}</h1>
      <p className="mb-6 mt-1 text-sm text-slate-600">
        Completed {formatDateTime(scan.completed_at)}, with engine {scan.engine_version} and rules {scan.ruleset_version}.
      </p>
      <div className="mb-6">
        <ScoreSummary
          score={scan.score}
          complete={scan.score_complete}
          counts={scan.findings_by_severity}
          scope={scan.scope_statement}
          addresses={[...scan.resolved_ips.a, ...scan.resolved_ips.aaaa]}
        />
      </div>
      <ResultsBreakdown results={report.results} />
    </Frame>
  );
}
