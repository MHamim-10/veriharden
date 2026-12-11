"use client";

import Link from "next/link";
import { useEffect, useState, type ReactNode } from "react";

import { SEVERITY_BAR, ScanStatusBadge, ScoreText, SeverityBadge } from "@/components/badges";
import { EmailVerificationBanner } from "@/components/email-banner";
import { SealGlyph } from "@/components/seal";
import { Alert, ButtonLink, Card, CardHeader, EmptyState, Loading, PageHeader, cx } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { SEVERITIES, SEVERITY_LABEL, formatDate, timeAgo } from "@/lib/format";
import type { Dashboard, ScorePoint } from "@/lib/types";

function Stat({ label, value, hint, proof = false }: { label: ReactNode; value: ReactNode; hint?: string; proof?: boolean }) {
  return (
    <div className={cx("px-5 py-5", proof ? "bg-seal-50" : "bg-white")}>
      <p className={cx("flex items-center gap-1.5 text-sm", proof ? "text-seal-700" : "text-slate-600")}>{label}</p>
      <p className={cx("display mt-2 text-[34px] leading-none tabular-nums", proof ? "text-seal-700" : "text-ink")}>{value}</p>
      {hint && <p className="mt-2 text-xs text-slate-500">{hint}</p>}
    </div>
  );
}

function SeverityDistribution({ counts }: { counts: Dashboard["open_findings"] }) {
  const total = SEVERITIES.reduce((sum, s) => sum + counts[s], 0);
  if (total === 0) {
    return <p className="text-sm text-slate-600">No open findings. Run an assessment to check your sites.</p>;
  }
  return (
    <div>
      <div className="flex h-3 overflow-hidden rounded-full bg-slate-100" role="img" aria-label="Open findings by severity">
        {SEVERITIES.map((s) =>
          counts[s] ? <div key={s} className={SEVERITY_BAR[s]} style={{ width: `${(counts[s] / total) * 100}%` }} /> : null,
        )}
      </div>
      <dl className="mt-4 grid grid-cols-5 gap-2 text-center">
        {SEVERITIES.map((s) => (
          <div key={s}>
            <dt className="text-xs text-slate-500">{SEVERITY_LABEL[s]}</dt>
            <dd className="text-lg font-semibold tabular-nums text-slate-900">{counts[s]}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

function ScoreHistory({ points }: { points: ScorePoint[] }) {
  const usable = points.filter((p) => p.score !== null);
  if (usable.length < 2) {
    return <p className="text-sm text-slate-600">Run at least two assessments to see your score trend.</p>;
  }
  const width = 560;
  const height = 140;
  const pad = 12;
  const step = (width - pad * 2) / (usable.length - 1);
  const y = (score: number) => pad + (1 - score / 100) * (height - pad * 2);
  const path = usable.map((p, i) => `${i === 0 ? "M" : "L"}${pad + i * step},${y(p.score as number)}`).join(" ");
  return (
    <svg viewBox={`0 0 ${width} ${height}`} className="h-36 w-full" role="img" aria-label="Score history across your recent assessments">
      {[0, 50, 100].map((v) => (
        <g key={v}>
          <line x1={pad} x2={width - pad} y1={y(v)} y2={y(v)} stroke="#d7dfdb" strokeDasharray="4 4" />
          <text x={width - pad} y={y(v) - 3} textAnchor="end" fontSize="10" fill="#94a3b8">
            {v}
          </text>
        </g>
      ))}
      <path d={path} fill="none" stroke="#186a5f" strokeWidth="2.5" strokeLinejoin="round" />
      {usable.map((p, i) => (
        <circle key={p.scan_id} cx={pad + i * step} cy={y(p.score as number)} r="3.5" fill={p.score_complete ? "#186a5f" : "#94a3b8"}>
          <title>{`${p.hostname}: ${p.score}${p.score_complete ? "" : " (incomplete)"} on ${formatDate(p.completed_at)}`}</title>
        </circle>
      ))}
    </svg>
  );
}

export default function DashboardPage() {
  const [data, setData] = useState<Dashboard | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api<Dashboard>("/dashboard").then(setData).catch((err) => setError(errorMessage(err)));
  }, []);

  if (error) return <Alert tone="error">{error}</Alert>;
  if (!data) return <Loading label="Loading your dashboard" />;

  const openCount = SEVERITIES.filter((s) => s !== "info").reduce((sum, s) => sum + data.open_findings[s], 0);

  return (
    <>
      <EmailVerificationBanner />
      <PageHeader
        title="Dashboard"
        description="An overview of your sites' configuration and what has been fixed."
        action={<ButtonLink href="/domains">{data.domains_total ? "Manage domains" : "Add your first domain"}</ButtonLink>}
      />

      <Card className="grid gap-px overflow-hidden bg-line sm:grid-cols-2 lg:grid-cols-4">
        <Stat label="Average score" value={data.average_score ?? "--"} hint="Latest complete assessment per domain" />
        <Stat label="Verified domains" value={`${data.domains_verified} of ${data.domains_total}`} hint="Ownership confirmed through DNS" />
        <Stat label="Open findings" value={openCount} hint={`Plus ${data.open_findings.info} suggestions; ${data.accepted_risks} accepted`} />
        <Stat
          proof
          label={
            <>
              <SealGlyph /> Resolved with evidence
            </>
          }
          value={data.resolved_findings}
          hint="Each confirmed by a later assessment"
        />
      </Card>

      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader title="Open findings by severity" />
          <div className="p-5">
            <SeverityDistribution counts={data.open_findings} />
          </div>
        </Card>
        <Card>
          <CardHeader title="Score history" description="Your last 30 completed assessments, oldest to newest." />
          <div className="p-5">
            <ScoreHistory points={data.score_history} />
          </div>
        </Card>
      </div>

      <div className="mt-6 grid gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader title="Recent assessments" description={`${data.scans_last_24h} of ${data.daily_scan_limit} assessments used in the last 24 hours.`} />
          {data.recent_scans.length === 0 ? (
            <EmptyState title="No assessments yet" description="Verify a domain, then run your first assessment." action={<ButtonLink href="/domains">Go to domains</ButtonLink>} />
          ) : (
            <ul className="divide-y divide-line">
              {data.recent_scans.map((scan) => (
                <li key={scan.id}>
                  <Link href={`/scans/${scan.id}`} className="flex items-center justify-between gap-4 px-5 py-3 hover:bg-slate-50">
                    <div className="min-w-0">
                      <p className="truncate text-sm font-medium text-slate-900">{scan.hostname}</p>
                      <p className="text-xs text-slate-500">
                        {timeAgo(scan.completed_at ?? scan.queued_at)}
                        {scan.trigger === "scheduled" ? ", scheduled" : ""}
                      </p>
                    </div>
                    <div className="flex items-center gap-3">
                      <ScanStatusBadge status={scan.status} />
                      <span className="w-10 text-right">
                        <ScoreText score={scan.score} complete={scan.score_complete} />
                      </span>
                    </div>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Card>
        <Card>
          <CardHeader title="Latest score per domain" />
          {data.latest_scores.length === 0 ? (
            <EmptyState title="No scores yet" />
          ) : (
            <ul className="divide-y divide-line">
              {data.latest_scores.map((point) => (
                <li key={point.domain_id}>
                  <Link href={`/domains/${point.domain_id}`} className="flex items-center justify-between gap-3 px-5 py-3 hover:bg-slate-50">
                    <span className="truncate text-sm text-slate-800">{point.hostname}</span>
                    <ScoreText score={point.score} complete={point.score_complete} />
                  </Link>
                </li>
              ))}
            </ul>
          )}
          <p className="border-t border-line px-5 py-3 text-xs text-slate-500">
            * Incomplete: some checks could not run. <SeverityBadge severity="info" /> findings never lower the score.
          </p>
        </Card>
      </div>
    </>
  );
}
