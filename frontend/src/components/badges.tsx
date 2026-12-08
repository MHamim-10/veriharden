import { CHANGE_LABEL, LIFECYCLE_LABEL, SEVERITY_LABEL, STATUS_LABEL, scoreTone } from "@/lib/format";
import type { Change, DomainStatus, FindingLifecycle, ResultStatus, ScanStatus, Severity } from "@/lib/types";

import { cx } from "./ui";

const PILL = "inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset whitespace-nowrap";

const SEVERITY_STYLE: Record<Severity, string> = {
  critical: "bg-red-50 text-red-800 ring-red-300",
  high: "bg-orange-50 text-orange-800 ring-orange-300",
  medium: "bg-amber-50 text-amber-800 ring-amber-300",
  low: "bg-sky-50 text-sky-800 ring-sky-300",
  info: "bg-slate-50 text-slate-700 ring-slate-300",
};

export const SEVERITY_BAR: Record<Severity, string> = {
  critical: "bg-red-600",
  high: "bg-orange-500",
  medium: "bg-amber-400",
  low: "bg-sky-500",
  info: "bg-slate-300",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={cx(PILL, SEVERITY_STYLE[severity])}>{SEVERITY_LABEL[severity]}</span>;
}

const STATUS_STYLE: Record<ResultStatus, string> = {
  pass: "bg-emerald-50 text-emerald-800 ring-emerald-300",
  fail: "bg-red-50 text-red-800 ring-red-300",
  warn: "bg-amber-50 text-amber-800 ring-amber-300",
  error: "bg-slate-100 text-slate-700 ring-slate-300",
  not_applicable: "bg-slate-50 text-slate-500 ring-slate-200",
};

export function ResultBadge({ status }: { status: ResultStatus }) {
  return <span className={cx(PILL, STATUS_STYLE[status])}>{STATUS_LABEL[status]}</span>;
}

const SCAN_STYLE: Record<ScanStatus, string> = {
  queued: "bg-slate-50 text-slate-700 ring-slate-300",
  running: "bg-sky-50 text-sky-800 ring-sky-300",
  completed: "bg-emerald-50 text-emerald-800 ring-emerald-300",
  failed: "bg-red-50 text-red-800 ring-red-300",
};

export function ScanStatusBadge({ status }: { status: ScanStatus }) {
  const label = { queued: "Queued", running: "Running", completed: "Completed", failed: "Failed" }[status];
  return <span className={cx(PILL, SCAN_STYLE[status])}>{label}</span>;
}

const DOMAIN_STYLE: Record<DomainStatus, string> = {
  pending: "bg-amber-50 text-amber-800 ring-amber-300",
  verified: "bg-emerald-50 text-emerald-800 ring-emerald-300",
  lapsed: "bg-red-50 text-red-800 ring-red-300",
};

export function DomainStatusBadge({ status }: { status: DomainStatus }) {
  const label = { pending: "Awaiting verification", verified: "Verified", lapsed: "Verification lapsed" }[status];
  return <span className={cx(PILL, DOMAIN_STYLE[status])}>{label}</span>;
}

const CHANGE_STYLE: Record<Change, string> = {
  resolved: "bg-emerald-50 text-emerald-800 ring-emerald-300",
  regressed: "bg-red-50 text-red-800 ring-red-300",
  new: "bg-orange-50 text-orange-800 ring-orange-300",
  persisting: "bg-amber-50 text-amber-800 ring-amber-300",
  unverified: "bg-slate-100 text-slate-700 ring-slate-300",
  unchanged: "bg-slate-50 text-slate-500 ring-slate-200",
};

export function ChangeBadge({ change }: { change: Change }) {
  return <span className={cx(PILL, CHANGE_STYLE[change])}>{CHANGE_LABEL[change]}</span>;
}

const LIFECYCLE_STYLE: Record<FindingLifecycle, string> = {
  open: "bg-red-50 text-red-800 ring-red-300",
  reopened: "bg-orange-50 text-orange-800 ring-orange-300",
  resolved: "bg-emerald-50 text-emerald-800 ring-emerald-300",
  accepted_risk: "bg-slate-100 text-slate-700 ring-slate-300",
};

export function LifecycleBadge({ state }: { state: FindingLifecycle }) {
  return <span className={cx(PILL, LIFECYCLE_STYLE[state])}>{LIFECYCLE_LABEL[state]}</span>;
}

const SCORE_COLORS = {
  good: { ring: "#0f766e", text: "text-brand-700" },
  fair: { ring: "#d97706", text: "text-amber-700" },
  poor: { ring: "#b91c1c", text: "text-red-700" },
  none: { ring: "#94a3b8", text: "text-slate-500" },
};

export function ScoreRing({ score, size = 112, incomplete = false }: { score: number | null; size?: number; incomplete?: boolean }) {
  const tone = scoreTone(score);
  const radius = 42;
  const circumference = 2 * Math.PI * radius;
  const filled = score === null ? 0 : (score / 100) * circumference;
  return (
    <div className="relative inline-flex shrink-0 items-center justify-center" style={{ width: size, height: size }}>
      <svg viewBox="0 0 100 100" className="h-full w-full -rotate-90" aria-hidden="true">
        <circle cx="50" cy="50" r={radius} fill="none" stroke="#e2e8f0" strokeWidth="9" />
        <circle
          cx="50"
          cy="50"
          r={radius}
          fill="none"
          stroke={SCORE_COLORS[tone].ring}
          strokeWidth="9"
          strokeLinecap="round"
          strokeDasharray={`${filled} ${circumference}`}
        />
      </svg>
      <div className="absolute text-center">
        <div className={cx("text-2xl font-bold tabular-nums", SCORE_COLORS[tone].text)}>{score ?? "--"}</div>
        <div className="text-[10px] uppercase tracking-wide text-slate-500">{incomplete ? "incomplete" : "of 100"}</div>
      </div>
      <span className="sr-only">{score === null ? "No score" : `Score ${score} out of 100${incomplete ? ", incomplete" : ""}`}</span>
    </div>
  );
}

export function ScoreText({ score, complete }: { score: number | null; complete: boolean }) {
  if (score === null) return <span className="text-slate-400">--</span>;
  const tone = scoreTone(score);
  return (
    <span className={cx("font-semibold tabular-nums", SCORE_COLORS[tone].text)} title={complete ? undefined : "Incomplete: some checks could not run"}>
      {score}
      {!complete && <span className="text-slate-400">*</span>}
    </span>
  );
}
