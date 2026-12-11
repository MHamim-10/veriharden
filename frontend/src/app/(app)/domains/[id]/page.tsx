"use client";

import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";

import { DomainStatusBadge, LifecycleBadge, ScanStatusBadge, ScoreText, SeverityBadge } from "@/components/badges";
import { CopyButton } from "@/components/copy-button";
import { SealGlyph } from "@/components/seal";
import { Alert, Button, ButtonLink, Card, CardHeader, EmptyState, Loading, PageHeader, cx } from "@/components/ui";
import { ApiError, api, errorMessage } from "@/lib/api";
import { formatDate, formatDateTime, severityRank, timeAgo } from "@/lib/format";
import type { DomainDetail, FindingState, MonitoringFrequency, Scan, ShareLink, VerifyResult } from "@/lib/types";

const FREQUENCIES: { value: MonitoringFrequency; label: string; hint: string }[] = [
  { value: "off", label: "Off", hint: "Only when you run one" },
  { value: "daily", label: "Daily", hint: "Every 24 hours" },
  { value: "weekly", label: "Weekly", hint: "Every 7 days" },
  { value: "monthly", label: "Monthly", hint: "Every 30 days" },
];

function MonitoringCard({ domain, onChange }: { domain: DomainDetail; onChange: (d: DomainDetail) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { frequency, alerts, next_scheduled_at: next } = domain.monitoring;
  const verified = domain.status === "verified";

  async function save(nextFrequency: MonitoringFrequency, nextAlerts: boolean) {
    setBusy(true);
    setError(null);
    try {
      onChange(
        await api<DomainDetail>(`/domains/${domain.id}/monitoring`, {
          method: "PUT",
          body: { frequency: nextFrequency, alerts: nextAlerts },
        }),
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader
        title="Monitoring"
        description="Re-assess this hostname automatically and get an email when something gets worse: a check that newly fails, a new finding, or a certificate close to expiry."
      />
      <div className="space-y-4 p-5">
        {error && <Alert tone="error">{error}</Alert>}
        {!verified && <Alert tone="info">Verify ownership first: only verified hostnames can be monitored.</Alert>}
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4" role="radiogroup" aria-label="How often to re-assess">
          {FREQUENCIES.map((option) => {
            const selected = option.value === frequency;
            return (
              <button
                key={option.value}
                type="button"
                role="radio"
                aria-checked={selected}
                disabled={busy || (!verified && option.value !== "off")}
                onClick={() => !selected && save(option.value, alerts)}
                className={cx(
                  "rounded-lg px-3 py-2.5 text-left ring-1 ring-inset transition-colors disabled:cursor-not-allowed disabled:opacity-50",
                  selected ? "bg-brand-50 ring-2 ring-brand-600" : "ring-line hover:bg-slate-50",
                )}
              >
                <span className={cx("block text-sm font-medium", selected ? "text-brand-800" : "text-slate-900")}>{option.label}</span>
                <span className="block text-xs text-slate-500">{option.hint}</span>
              </button>
            );
          })}
        </div>
        <label className="flex items-start gap-3 text-sm text-slate-700">
          <input
            type="checkbox"
            checked={alerts}
            disabled={busy || frequency === "off"}
            onChange={(e) => save(frequency, e.target.checked)}
            className="mt-0.5 h-4 w-4 rounded border-slate-300"
          />
          <span>
            Email me when a scheduled assessment finds something worse, or cannot run.
            <span className="block text-xs text-slate-500">Informational suggestions never trigger an email.</span>
          </span>
        </label>
        {frequency !== "off" && (
          <p className="text-sm text-slate-600">
            Next scheduled assessment: <strong className="font-medium text-slate-900">{next ? formatDateTime(next) : "soon"}</strong>.{" "}
            <span className="text-slate-500">
              On free hosting the scanner sleeps when idle, so a scheduled assessment can start up to a few hours late.
            </span>
          </p>
        )}
      </div>
    </Card>
  );
}

function ShareLinksCard({ domainId }: { domainId: string }) {
  const [links, setLinks] = useState<ShareLink[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showInactive, setShowInactive] = useState(false);

  const load = useCallback(async () => {
    try {
      setLinks(await api<ShareLink[]>(`/shares?domain_id=${encodeURIComponent(domainId)}`));
    } catch (err) {
      setError(errorMessage(err));
    }
  }, [domainId]);

  useEffect(() => {
    void load();
  }, [load]);

  async function revoke(id: string) {
    setError(null);
    try {
      await api(`/shares/${id}`, { method: "DELETE" });
      await load();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  if (links === null && !error) return null;
  const active = (links ?? []).filter((l) => l.active);
  const inactive = (links ?? []).filter((l) => !l.active);
  if (active.length === 0 && inactive.length === 0) return null;

  return (
    <Card>
      <CardHeader
        title="Shared links"
        description="Read-only links you created for reports of this domain. Revoke a link to stop it working immediately."
      />
      {error && (
        <div className="px-5 pt-4">
          <Alert tone="error">{error}</Alert>
        </div>
      )}
      <ul className="divide-y divide-line">
        {[...active, ...(showInactive ? inactive : [])].map((link) => (
          <li key={link.id} className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 text-sm">
            <div className="min-w-0">
              <p className="font-medium text-slate-900">
                {link.kind === "scan" ? "Assessment report" : "Remediation proof"}
                <span className="ml-2 font-mono text-xs font-normal text-slate-500">…{link.token_hint}</span>
              </p>
              {link.label && <p className="mt-0.5 text-xs text-slate-600">{link.label}</p>}
              <p className="mt-0.5 text-xs text-slate-500">
                Created {formatDate(link.created_at)},{" "}
                {link.revoked_at ? `revoked ${formatDate(link.revoked_at)}` : link.active ? `expires ${formatDate(link.expires_at)}` : `expired ${formatDate(link.expires_at)}`}.
                Opened {link.view_count} time{link.view_count === 1 ? "" : "s"}.
              </p>
            </div>
            <div className="flex items-center gap-3">
              <Link
                href={link.kind === "scan" ? `/scans/${link.scan_id}` : `/domains/${link.domain_id}/compare?base=${link.base_scan_id}&target=${link.scan_id}`}
                className="text-xs font-medium text-brand-700 hover:underline"
              >
                Open
              </Link>
              {link.active && (
                <button
                  type="button"
                  onClick={() => revoke(link.id)}
                  className="rounded-md px-2 py-1 text-xs font-medium text-red-700 hover:bg-red-50"
                >
                  Revoke
                </button>
              )}
            </div>
          </li>
        ))}
      </ul>
      {inactive.length > 0 && (
        <div className="border-t border-slate-100 px-5 py-3">
          <button type="button" className="text-sm font-medium text-brand-700 hover:underline" onClick={() => setShowInactive((v) => !v)}>
            {showInactive ? "Hide" : "Show"} {inactive.length} expired or revoked link{inactive.length === 1 ? "" : "s"}
          </button>
        </div>
      )}
    </Card>
  );
}

function VerificationCard({ domain, onChange }: { domain: DomainDetail; onChange: (d: DomainDetail) => void }) {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<VerifyResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const challenge = domain.challenge;

  async function verify() {
    setBusy(true);
    setError(null);
    try {
      const res = await api<VerifyResult>(`/domains/${domain.id}/verify`, { method: "POST" });
      setResult(res);
      onChange(res.domain);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function reissue() {
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      onChange(await api<DomainDetail>(`/domains/${domain.id}/challenge`, { method: "POST" }));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader
        title={domain.status === "lapsed" ? "Verify ownership again" : "Verify that you control this hostname"}
        description={
          domain.status === "lapsed"
            ? "The verification record was not found during the last assessment. Publish it again (or a new one) and re-verify."
            : "Add this DNS record at your DNS provider, then check it. DNS changes can take a few minutes to appear."
        }
      />
      <div className="space-y-4 p-5">
        {error && <Alert tone="error">{error}</Alert>}
        {challenge && !challenge.expired ? (
          <>
            <dl className="divide-y divide-line rounded-md ring-1 ring-line">
              {[
                ["Type", challenge.record_type],
                ["Name / host", challenge.record_name],
                ["Value / content", challenge.record_value],
              ].map(([label, value]) => (
                <div key={label} className="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
                  <dt className="w-32 text-sm text-slate-500">{label}</dt>
                  <dd className="flex min-w-0 flex-1 items-center justify-between gap-3">
                    <code className="break-all font-mono text-sm text-slate-900">{value}</code>
                    {label !== "Type" && <CopyButton text={value} />}
                  </dd>
                </div>
              ))}
            </dl>
            <p className="text-xs text-slate-500">
              Some DNS providers add your domain to the name automatically: if so, enter only the part before your
              domain. The record value is unique to this domain in your account. Record expires {formatDate(challenge.expires_at)} if not verified.
            </p>
            <div className="flex flex-wrap gap-2">
              <Button onClick={verify} busy={busy}>
                Check DNS record
              </Button>
              <Button variant="secondary" onClick={reissue} disabled={busy}>
                Generate a new record
              </Button>
            </div>
          </>
        ) : (
          <div className="space-y-3">
            <Alert tone="warning">This verification record has expired.</Alert>
            <Button onClick={reissue} busy={busy}>
              Generate a new record
            </Button>
          </div>
        )}
        {result && !result.verified && (
          <Alert tone="warning" title="Record not found yet">
            {result.observed_values.length ? (
              <>
                We found these TXT values at {result.record_name}, but none matched:
                <ul className="mt-2 list-inside list-disc font-mono text-xs">
                  {result.observed_values.map((value) => (
                    <li key={value} className="break-all">
                      {value}
                    </li>
                  ))}
                </ul>
              </>
            ) : (
              <>No TXT record exists at {result.record_name} yet. If you just added it, wait a few minutes and try again.</>
            )}
          </Alert>
        )}
        {result?.verified && <Alert tone="success">Ownership verified. You can now run assessments.</Alert>}
      </div>
    </Card>
  );
}

function AcceptRiskForm({ finding, onSave, onCancel }: { finding: FindingState; onSave: (note: string) => Promise<void>; onCancel: () => void }) {
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <form
      className="mt-3 space-y-2"
      onSubmit={async (event) => {
        event.preventDefault();
        setBusy(true);
        await onSave(note);
        setBusy(false);
      }}
    >
      <label htmlFor={`note-${finding.fingerprint}`} className="block text-xs font-medium text-slate-700">
        Why is this risk acceptable? (shown in reports and the audit log)
      </label>
      <textarea
        id={`note-${finding.fingerprint}`}
        maxLength={500}
        rows={2}
        value={note}
        onChange={(e) => setNote(e.target.value)}
        className="block w-full rounded-md border-0 px-3 py-2 text-sm ring-1 ring-inset ring-line focus:ring-2 focus:ring-brand-600"
      />
      <div className="flex gap-2">
        <Button type="submit" busy={busy} disabled={!note.trim()} className="px-3 py-1.5 text-xs">
          Accept risk
        </Button>
        <Button type="button" variant="ghost" onClick={onCancel} className="px-3 py-1.5 text-xs">
          Cancel
        </Button>
      </div>
    </form>
  );
}

function FindingsCard({ domainId, findings, reload }: { domainId: string; findings: FindingState[]; reload: () => void }) {
  const [editing, setEditing] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showResolved, setShowResolved] = useState(false);

  async function update(fingerprint: string, state: "accepted_risk" | "open", note = "") {
    setError(null);
    try {
      await api(`/domains/${domainId}/findings/${fingerprint}`, { method: "PATCH", body: { state, note } });
      setEditing(null);
      reload();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  const active = findings
    .filter((f) => f.state === "open" || f.state === "reopened")
    .sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
  const accepted = findings.filter((f) => f.state === "accepted_risk");
  const resolved = findings.filter((f) => f.state === "resolved");

  return (
    <Card>
      <CardHeader
        title="Findings across assessments"
        description="Each finding is tracked over time. Only a passing result in a later assessment can mark it resolved."
      />
      {error && (
        <div className="px-5 pt-4">
          <Alert tone="error">{error}</Alert>
        </div>
      )}
      {findings.length === 0 ? (
        <EmptyState title="No findings recorded yet" description="Findings appear after the first completed assessment." />
      ) : (
        <div className="divide-y divide-line">
          {[...active, ...accepted].map((f) => (
            <div key={f.fingerprint} className="px-5 py-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0">
                  <p className="text-sm font-medium text-slate-900">
                    {f.title}
                    {f.subject && <span className="font-normal text-slate-500"> ({f.subject})</span>}
                  </p>
                  {f.state === "accepted_risk" && f.note && <p className="mt-0.5 text-xs text-slate-600">Accepted: {f.note}</p>}
                </div>
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={f.severity} />
                  <LifecycleBadge state={f.state} />
                  {f.state === "accepted_risk" ? (
                    <Button variant="ghost" className="px-2 py-1 text-xs" onClick={() => update(f.fingerprint, "open")}>
                      Reopen
                    </Button>
                  ) : (
                    <Button variant="ghost" className="px-2 py-1 text-xs" onClick={() => setEditing(f.fingerprint)}>
                      Accept risk
                    </Button>
                  )}
                </div>
              </div>
              {editing === f.fingerprint && (
                <AcceptRiskForm finding={f} onSave={(note) => update(f.fingerprint, "accepted_risk", note)} onCancel={() => setEditing(null)} />
              )}
            </div>
          ))}
          {resolved.length > 0 && (
            <div className="px-5 py-3">
              <button type="button" className="text-sm font-medium text-brand-700 hover:underline" onClick={() => setShowResolved((v) => !v)}>
                {showResolved ? "Hide" : "Show"} {resolved.length} resolved finding{resolved.length === 1 ? "" : "s"}
              </button>
              {showResolved && (
                <ul className="mt-2 space-y-2">
                  {resolved.map((f) => (
                    <li key={f.fingerprint} className="flex flex-wrap items-center justify-between gap-2 text-sm">
                      <span className="text-slate-700">
                        {f.title}
                        {f.subject && <span className="text-slate-500"> ({f.subject})</span>}
                      </span>
                      <span className="flex items-center gap-2">
                        <SealGlyph />
                        <LifecycleBadge state="resolved" />
                        {f.resolved_by_scan_id && (
                          <Link href={`/scans/${f.resolved_by_scan_id}`} className="text-xs text-brand-700 hover:underline">
                            evidence
                          </Link>
                        )}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>
      )}
    </Card>
  );
}

function HistoryCard({ domainId, scans }: { domainId: string; scans: Scan[] }) {
  const router = useRouter();
  const completed = scans.filter((s) => s.status === "completed");
  const [selected, setSelected] = useState<string[]>([]);

  function toggle(id: string) {
    setSelected((current) => (current.includes(id) ? current.filter((x) => x !== id) : [...current.slice(-1), id]));
  }

  return (
    <Card>
      <CardHeader
        title="Assessment history"
        description="Select two completed assessments to compare them."
        action={
          <Button
            variant="secondary"
            disabled={selected.length !== 2}
            onClick={() => router.push(`/domains/${domainId}/compare?base=${selected[0]}&target=${selected[1]}`)}
          >
            Compare selected
          </Button>
        }
      />
      {scans.length === 0 ? (
        <EmptyState title="No assessments yet" />
      ) : (
        <div className="overflow-x-auto">
          <table className="min-w-full text-sm">
            <thead className="bg-paper text-left text-xs text-slate-500">
              <tr>
                <th scope="col" className="w-10 px-5 py-2">
                  <span className="sr-only">Select</span>
                </th>
                <th scope="col" className="px-3 py-2 font-medium">Started</th>
                <th scope="col" className="px-3 py-2 font-medium">Status</th>
                <th scope="col" className="px-3 py-2 font-medium">Score</th>
                <th scope="col" className="px-5 py-2 font-medium">
                  <span className="sr-only">Open</span>
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {scans.map((scan) => (
                <tr key={scan.id}>
                  <td className="px-5 py-2.5">
                    {scan.status === "completed" && completed.length > 1 && (
                      <input
                        type="checkbox"
                        aria-label={`Select assessment from ${formatDateTime(scan.queued_at)}`}
                        checked={selected.includes(scan.id)}
                        onChange={() => toggle(scan.id)}
                        className="h-4 w-4 rounded border-slate-300"
                      />
                    )}
                  </td>
                  <td className="px-3 py-2.5 text-slate-700">
                    {formatDateTime(scan.queued_at)}
                    {scan.trigger === "scheduled" && (
                      <span className="ml-2 rounded bg-slate-100 px-1.5 py-0.5 text-[11px] font-medium text-slate-600">Scheduled</span>
                    )}
                  </td>
                  <td className="px-3 py-2.5">
                    <ScanStatusBadge status={scan.status} />
                    {scan.status === "failed" && scan.error_detail && <p className="mt-1 max-w-xs text-xs text-slate-500">{scan.error_detail}</p>}
                  </td>
                  <td className="px-3 py-2.5">
                    <ScoreText score={scan.score} complete={scan.score_complete} />
                  </td>
                  <td className="px-5 py-2.5 text-right">
                    <Link href={`/scans/${scan.id}`} className="text-sm font-medium text-brand-700 hover:underline">
                      View
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

function DangerZone({ domain }: { domain: DomainDetail }) {
  const router = useRouter();
  const [confirming, setConfirming] = useState(false);
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function remove() {
    setBusy(true);
    try {
      await api(`/domains/${domain.id}`, { method: "DELETE" });
      router.replace("/domains");
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader title="Remove domain" description="Removes the domain from your list. Its assessment history is kept as evidence until you delete your account." />
      <div className="space-y-3 p-5">
        {error && <Alert tone="error">{error}</Alert>}
        {!confirming ? (
          <Button variant="secondary" onClick={() => setConfirming(true)}>
            Remove {domain.hostname}
          </Button>
        ) : (
          <div className="space-y-2">
            <label htmlFor="confirm-remove" className="block text-sm text-slate-700">
              Type <strong>{domain.hostname}</strong> to confirm.
            </label>
            <input
              id="confirm-remove"
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              className="block w-full max-w-sm rounded-md border-0 px-3 py-2 text-sm ring-1 ring-inset ring-line"
            />
            <div className="flex gap-2">
              <Button variant="danger" busy={busy} disabled={typed.trim().toLowerCase() !== domain.hostname} onClick={remove}>
                Remove domain
              </Button>
              <Button variant="ghost" onClick={() => setConfirming(false)}>
                Cancel
              </Button>
            </div>
          </div>
        )}
      </div>
    </Card>
  );
}

export default function DomainDetailPage() {
  const params = useParams<{ id: string }>();
  const id = params.id;
  const router = useRouter();
  const [domain, setDomain] = useState<DomainDetail | null>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const [findings, setFindings] = useState<FindingState[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notFound, setNotFound] = useState(false);
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [d, s, f] = await Promise.all([
        api<DomainDetail>(`/domains/${id}`),
        api<Scan[]>(`/domains/${id}/scans`),
        api<FindingState[]>(`/domains/${id}/findings`),
      ]);
      setDomain(d);
      setScans(s);
      setFindings(f);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) setNotFound(true);
      else setError(errorMessage(err));
    }
  }, [id]);

  useEffect(() => {
    void load();
  }, [load]);

  async function startScan() {
    setStarting(true);
    setStartError(null);
    try {
      const scan = await api<Scan>(`/domains/${id}/scans`, { method: "POST" });
      router.push(`/scans/${scan.id}`);
    } catch (err) {
      setStartError(errorMessage(err));
      setStarting(false);
    }
  }

  if (notFound) {
    return <EmptyState title="Domain not found" description="It may have been removed." action={<ButtonLink href="/domains">Back to domains</ButtonLink>} />;
  }
  if (error) return <Alert tone="error">{error}</Alert>;
  if (!domain) return <Loading label="Loading domain" />;

  const active = domain.latest_scan && (domain.latest_scan.status === "queued" || domain.latest_scan.status === "running");

  return (
    <>
      <nav className="mb-2 text-sm text-slate-500">
        <Link href="/domains" className="hover:underline">
          Domains
        </Link>{" "}
        / {domain.hostname}
      </nav>
      <PageHeader
        title={domain.hostname}
        description={
          <span className="inline-flex flex-wrap items-center gap-2">
            <DomainStatusBadge status={domain.status} />
            {domain.last_verified_at && <span>Ownership last confirmed {timeAgo(domain.last_verified_at)}</span>}
          </span>
        }
        action={
          domain.status === "verified" ? (
            active ? (
              <ButtonLink href={`/scans/${domain.latest_scan!.id}`}>View running assessment</ButtonLink>
            ) : (
              <Button onClick={startScan} busy={starting}>
                Run assessment
              </Button>
            )
          ) : undefined
        }
      />
      {startError && (
        <div className="mb-6">
          <Alert tone="error">{startError}</Alert>
        </div>
      )}

      <div className="space-y-6">
        {domain.status !== "verified" && <VerificationCard domain={domain} onChange={setDomain} />}
        {domain.latest_completed_scan && (
          <Card className="flex flex-wrap items-center justify-between gap-4 p-5">
            <div>
              <p className="text-sm text-slate-600">Latest completed assessment</p>
              <p className="mt-1 text-sm text-slate-800">{formatDateTime(domain.latest_completed_scan.completed_at)}</p>
            </div>
            <div className="flex items-center gap-4">
              <span className="text-3xl">
                <ScoreText score={domain.latest_completed_scan.score} complete={domain.latest_completed_scan.score_complete} />
              </span>
              <ButtonLink href={`/scans/${domain.latest_completed_scan.id}`} variant="secondary">
                View results
              </ButtonLink>
            </div>
          </Card>
        )}
        <FindingsCard domainId={domain.id} findings={findings} reload={load} />
        <MonitoringCard domain={domain} onChange={setDomain} />
        <HistoryCard domainId={domain.id} scans={scans} />
        <ShareLinksCard domainId={domain.id} />
        <DangerZone domain={domain} />
      </div>
    </>
  );
}
