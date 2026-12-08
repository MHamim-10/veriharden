"use client";

import Link from "next/link";
import { useParams, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";

import { ChangeBadge, ScoreText } from "@/components/badges";
import { Alert, Card, CardHeader, EmptyState, Loading, PageHeader } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { CHANGE_LABEL, STATUS_LABEL, formatDateTime } from "@/lib/format";
import type { Change, Comparison, ComparisonEntry, Scan } from "@/lib/types";

const SUMMARY_ORDER: Change[] = ["resolved", "regressed", "new", "persisting", "unverified"];

function statusText(entry: ComparisonEntry, side: "base" | "target"): string {
  const status = side === "base" ? entry.base_status : entry.target_status;
  const severity = side === "base" ? entry.base_severity : entry.target_severity;
  if (!status) return "Not seen";
  const label = STATUS_LABEL[status];
  return (status === "fail" || status === "warn") && severity ? `${label} (${severity})` : label;
}

function CompareView() {
  const { id } = useParams<{ id: string }>();
  const params = useSearchParams();
  const [comparison, setComparison] = useState<Comparison | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [needsTwo, setNeedsTwo] = useState(false);
  const [showUnchanged, setShowUnchanged] = useState(false);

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
  const entries = comparison.entries.filter((e) => showUnchanged || e.change !== "unchanged");
  const delta = comparison.score_delta;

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
          <a
            href={`/api/v1/domains/${id}/compare/report.pdf?base=${base.id}&target=${target.id}`}
            className="inline-flex items-center rounded-md bg-brand-700 px-3.5 py-2 text-sm font-medium text-white hover:bg-brand-800"
          >
            Download proof report (PDF)
          </a>
        }
      />

      <div className="grid gap-4 sm:grid-cols-3">
        <Card className="p-5">
          <p className="text-sm text-slate-600">Before</p>
          <p className="mt-2 text-3xl">
            <ScoreText score={base.score} complete={base.score_complete} />
          </p>
          <Link href={`/scans/${base.id}`} className="mt-1 block text-xs text-brand-700 hover:underline">
            {formatDateTime(base.completed_at)}
          </Link>
        </Card>
        <Card className="p-5">
          <p className="text-sm text-slate-600">After</p>
          <p className="mt-2 text-3xl">
            <ScoreText score={target.score} complete={target.score_complete} />
          </p>
          <Link href={`/scans/${target.id}`} className="mt-1 block text-xs text-brand-700 hover:underline">
            {formatDateTime(target.completed_at)}
          </Link>
        </Card>
        <Card className="p-5">
          <p className="text-sm text-slate-600">Score change</p>
          <p className={`mt-2 text-3xl font-semibold tabular-nums ${delta === null ? "text-slate-400" : delta >= 0 ? "text-brand-700" : "text-red-700"}`}>
            {delta === null ? "n/a" : `${delta > 0 ? "+" : ""}${delta}`}
          </p>
          {delta === null && <p className="mt-1 text-xs text-slate-500">Not comparable: one assessment was incomplete.</p>}
        </Card>
      </div>

      <div className="mt-6 flex flex-wrap gap-2">
        {SUMMARY_ORDER.map((change) => (
          <span key={change} className="inline-flex items-center gap-2 rounded-md bg-white px-3 py-1.5 text-sm ring-1 ring-slate-200">
            <ChangeBadge change={change} />
            <span className="font-semibold tabular-nums">{comparison.summary[change] ?? 0}</span>
          </span>
        ))}
      </div>

      <Card className="mt-6">
        <CardHeader
          title="Changes by check"
          description="Resolved means the later assessment recorded a passing result for the same check. Checks that could not run are shown as not verified."
          action={
            <label className="flex items-center gap-2 text-sm text-slate-700">
              <input type="checkbox" checked={showUnchanged} onChange={(e) => setShowUnchanged(e.target.checked)} className="h-4 w-4 rounded border-slate-300" />
              Show unchanged
            </label>
          }
        />
        {entries.length === 0 ? (
          <EmptyState title="No differences" description="Both assessments recorded the same results." />
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full text-sm">
              <thead className="bg-slate-50 text-left text-xs uppercase tracking-wide text-slate-500">
                <tr>
                  <th scope="col" className="px-5 py-2 font-medium">Check</th>
                  <th scope="col" className="px-3 py-2 font-medium">Before</th>
                  <th scope="col" className="px-3 py-2 font-medium">After</th>
                  <th scope="col" className="px-5 py-2 font-medium">Change</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {entries.map((entry) => (
                  <tr key={entry.fingerprint}>
                    <td className="px-5 py-3">
                      <p className="font-medium text-slate-900">
                        {entry.title}
                        {entry.subject && <span className="font-normal text-slate-500"> ({entry.subject})</span>}
                      </p>
                      {entry.target_summary && <p className="mt-0.5 max-w-xl text-xs text-slate-500">{entry.target_summary}</p>}
                    </td>
                    <td className="px-3 py-3 text-slate-700">{statusText(entry, "base")}</td>
                    <td className="px-3 py-3 text-slate-700">{statusText(entry, "target")}</td>
                    <td className="px-5 py-3">
                      <ChangeBadge change={entry.change} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <p className="mt-4 text-xs text-slate-500">
        {CHANGE_LABEL.unverified}: the later assessment could not check this item, so no conclusion is drawn.
      </p>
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
