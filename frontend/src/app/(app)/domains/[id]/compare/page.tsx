"use client";

import Link from "next/link";
import { useParams, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";

import { ComparisonView } from "@/components/comparison-view";
import { SharePanel } from "@/components/share-panel";
import { Alert, EmptyState, Loading, PageHeader } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import type { Comparison, Scan } from "@/lib/types";

function CompareView() {
  const { id } = useParams<{ id: string }>();
  const params = useSearchParams();
  const [comparison, setComparison] = useState<Comparison | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [needsTwo, setNeedsTwo] = useState(false);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      try {
        let base = params.get("base");
        let target = params.get("target");
        if (!base || !target) {
          const scans = await api<Scan[]>(`/domains/${id}/scans`);
          const completed = scans.filter((s) => s.status === "completed");
          if (completed.length < 2) {
            if (!cancelled) setNeedsTwo(true);
            return;
          }
          target = completed[0].id;
          base = completed[1].id;
        }
        const data = await api<Comparison>(`/domains/${id}/compare?base=${encodeURIComponent(base)}&target=${encodeURIComponent(target)}`);
        if (!cancelled) setComparison(data);
      } catch (err) {
        if (!cancelled) setError(errorMessage(err));
      }
    }
    void load();
    return () => {
      cancelled = true;
    };
  }, [id, params]);

  if (error) return <Alert tone="error">{error}</Alert>;
  if (needsTwo) {
    return <EmptyState title="Two completed assessments are needed" description="Run another assessment after making changes, then compare." />;
  }
  if (!comparison) return <Loading label="Comparing assessments" />;

  const { base, target } = comparison;

  return (
    <>
      <nav className="mb-2 text-sm text-slate-500">
        <Link href="/domains" className="hover:underline">
          Domains
        </Link>{" "}
        /{" "}
        <Link href={`/domains/${id}`} className="hover:underline">
          {comparison.hostname}
        </Link>{" "}
        / Compare
      </nav>
      <PageHeader
        title="Remediation proof"
        description={`${comparison.hostname}: ${formatDateTime(base.completed_at)} compared with ${formatDateTime(target.completed_at)}`}
        action={
          <>
            <SharePanel target={{ kind: "comparison", domainId: id, baseId: base.id, targetId: target.id }} buttonLabel="Share proof" />
            <a
              href={`/api/v1/domains/${id}/compare/report.pdf?base=${base.id}&target=${target.id}`}
              className="inline-flex items-center rounded-md bg-brand-700 px-3.5 py-2 text-sm font-medium text-white hover:bg-brand-800"
            >
              Download proof report (PDF)
            </a>
          </>
        }
      />
      <ComparisonView
        base={base}
        target={target}
        scoreDelta={comparison.score_delta}
        summary={comparison.summary}
        entries={comparison.entries}
        scanHref={(scanId) => `/scans/${scanId}`}
      />
    </>
  );
}

export default function ComparePage() {
  return (
    <Suspense fallback={<Loading />}>
      <CompareView />
    </Suspense>
  );
}
