"use client";

// Before/after comparison of two assessments. Shared by the signed-in
// comparison page and the public share page.

import Link from "next/link";
import { useState } from "react";

import { CHANGE_LABEL, STATUS_LABEL, formatDateTime } from "@/lib/format";
import type { Change, ComparisonEntry, ComparisonSide } from "@/lib/types";

import { ChangeBadge, ScoreText } from "./badges";
import { ProofSeal } from "./seal";
import { Card, CardHeader, EmptyState } from "./ui";

const SUMMARY_ORDER: Change[] = ["resolved", "regressed", "new", "persisting", "unverified"];

function statusText(entry: ComparisonEntry, side: "base" | "target"): string {
  const status = side === "base" ? entry.base_status : entry.target_status;
  const severity = side === "base" ? entry.base_severity : entry.target_severity;
  if (!status) return "Not seen";
  const label = STATUS_LABEL[status];
  return (status === "fail" || status === "warn") && severity ? `${label} (${severity})` : label;
}

function Side({ label, side, scanHref }: { label: string; side: ComparisonSide; scanHref?: (id: string) => string }) {
  const when = formatDateTime(side.completed_at);
  return (
    <Card className="p-5">
      <p className="text-sm text-slate-600">{label}</p>
      <p className="mt-2 text-3xl">
        <ScoreText score={side.score} complete={side.score_complete} />
      </p>
      {scanHref && side.id ? (
        <Link href={scanHref(side.id)} className="mt-1 block text-xs text-brand-700 hover:underline">
          {when}
        </Link>
      ) : (
        <p className="mt-1 text-xs text-slate-500">{when}</p>
      )}
    </Card>
  );
}

export function ComparisonView({
  base,
  target,
  scoreDelta,
  summary,
  entries,
  scanHref,
}: {
  base: ComparisonSide;
  target: ComparisonSide;
  scoreDelta: number | null;
  summary: Record<Change, number>;
  entries: ComparisonEntry[];
  scanHref?: (id: string) => string;
}) {
  const [showUnchanged, setShowUnchanged] = useState(false);
  const visible = entries.filter((e) => showUnchanged || e.change !== "unchanged");
  return (
    <>
      <div className="grid gap-4 sm:grid-cols-3">
        <Side label="Before" side={base} scanHref={scanHref} />
        <Side label="After" side={target} scanHref={scanHref} />
        <Card className="p-5">
          <p className="text-sm text-slate-600">Score change</p>
          <p
            className={`mt-2 text-3xl font-semibold tabular-nums ${
              scoreDelta === null ? "text-slate-400" : scoreDelta >= 0 ? "text-brand-700" : "text-red-700"
            }`}
          >
            {scoreDelta === null ? "n/a" : `${scoreDelta > 0 ? "+" : ""}${scoreDelta}`}
          </p>
          {scoreDelta === null && <p className="mt-1 text-xs text-slate-500">Not comparable: one assessment was incomplete.</p>}
        </Card>
      </div>

      {(summary.resolved ?? 0) > 0 && (
        <div className="mt-6 flex items-center gap-5 rounded-xl bg-seal-50 px-5 py-4 ring-1 ring-seal-100">
          <ProofSeal className="h-16 w-16 shrink-0" />
          <p className="text-sm leading-relaxed text-seal-700">
            <strong className="font-semibold">
              {summary.resolved} finding{summary.resolved === 1 ? "" : "s"} resolved with evidence.
            </strong>{" "}
            Each one failed or warned in the earlier assessment and passed the same check in the later one.
            {(summary.regressed ?? 0) > 0 && ` ${summary.regressed} check${summary.regressed === 1 ? "" : "s"} got worse in the same period.`}
          </p>
        </div>
      )}

      <div className="mt-6 flex flex-wrap gap-2">
        {SUMMARY_ORDER.map((change) => (
          <span key={change} className="inline-flex items-center gap-2 rounded-lg bg-white px-3 py-1.5 text-sm ring-1 ring-line">
            <ChangeBadge change={change} />
            <span className="font-semibold tabular-nums">{summary[change] ?? 0}</span>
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
        {visible.length === 0 ? (
          <EmptyState title="No differences" description="Both assessments recorded the same results." />
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full text-sm">
              <thead className="bg-paper text-left text-xs text-slate-500">
                <tr>
                  <th scope="col" className="px-5 py-2 font-medium">Check</th>
                  <th scope="col" className="px-3 py-2 font-medium">Before</th>
                  <th scope="col" className="px-3 py-2 font-medium">After</th>
                  <th scope="col" className="px-5 py-2 font-medium">Change</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {visible.map((entry) => (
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
