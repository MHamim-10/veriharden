"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState, type FormEvent } from "react";

import { DomainStatusBadge, ScoreText } from "@/components/badges";
import { EmailVerificationBanner } from "@/components/email-banner";
import { Alert, Button, Card, CardHeader, EmptyState, Field, Loading, PageHeader } from "@/components/ui";
import { ApiError, api, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { SEVERITIES, timeAgo } from "@/lib/format";
import type { Domain, DomainDetail } from "@/lib/types";

function AddDomainForm() {
  const router = useRouter();
  const { user } = useAuth();
  const [hostname, setHostname] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setFieldErrors({});
    try {
      const domain = await api<DomainDetail>("/domains", {
        method: "POST",
        body: { hostname, authorization_confirmed: confirmed },
      });
      router.push(`/domains/${domain.id}`);
    } catch (err) {
      if (err instanceof ApiError && Object.keys(err.fieldErrors).length) setFieldErrors(err.fieldErrors);
      else setError(errorMessage(err));
      setBusy(false);
    }
  }

  const disabled = !user?.email_verified;
  return (
    <Card>
      <CardHeader title="Add a domain" description="Enter the exact hostname visitors use, such as example.com or www.example.com. Each hostname is verified separately." />
      <form onSubmit={submit} className="space-y-4 p-5" noValidate>
        {error && <Alert tone="error">{error}</Alert>}
        <Field
          id="hostname"
          label="Hostname"
          placeholder="www.example.com"
          autoComplete="off"
          spellCheck={false}
          value={hostname}
          onChange={(e) => setHostname(e.target.value)}
          error={fieldErrors.hostname}
          hint="No http://, paths or ports. IP addresses and internal names cannot be assessed."
          disabled={disabled}
        />
        <label className="flex items-start gap-3 text-sm text-slate-700">
          <input
            type="checkbox"
            className="mt-0.5 h-4 w-4 rounded border-slate-300 text-brand-700"
            checked={confirmed}
            onChange={(e) => setConfirmed(e.target.checked)}
            disabled={disabled}
          />
          <span>
            I own this hostname or have written permission from its owner to assess its security configuration.
            {fieldErrors.authorization_confirmed && <span className="block text-red-700">Please confirm this to continue.</span>}
          </span>
        </label>
        <Button type="submit" busy={busy} disabled={disabled || !hostname.trim() || !confirmed}>
          Add domain
        </Button>
      </form>
    </Card>
  );
}

export default function DomainsPage() {
  const [domains, setDomains] = useState<Domain[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api<Domain[]>("/domains").then(setDomains).catch((err) => setError(errorMessage(err)));
  }, []);

  return (
    <>
      <EmailVerificationBanner />
      <PageHeader title="Domains" description="Hostnames you have added. Only verified hostnames can be assessed." />
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="lg:col-span-2">
          <Card>
            <CardHeader title="Your domains" />
            {error ? (
              <div className="p-5">
                <Alert tone="error">{error}</Alert>
              </div>
            ) : !domains ? (
              <div className="px-5">
                <Loading />
              </div>
            ) : domains.length === 0 ? (
              <EmptyState title="No domains yet" description="Add a hostname on the right to get started." />
            ) : (
              <div className="overflow-x-auto">
                <table className="min-w-full text-sm">
                  <thead className="bg-slate-50 text-left text-xs uppercase tracking-wide text-slate-500">
                    <tr>
                      <th scope="col" className="px-5 py-2 font-medium">Hostname</th>
                      <th scope="col" className="px-3 py-2 font-medium">Status</th>
                      <th scope="col" className="px-3 py-2 font-medium">Score</th>
                      <th scope="col" className="px-3 py-2 font-medium">Open findings</th>
                      <th scope="col" className="px-5 py-2 font-medium">Last assessed</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {domains.map((d) => {
                      const open = SEVERITIES.filter((s) => s !== "info").reduce((sum, s) => sum + d.open_findings[s], 0);
                      return (
                        <tr key={d.id} className="hover:bg-slate-50">
                          <td className="px-5 py-3">
                            <Link href={`/domains/${d.id}`} className="font-medium text-brand-800 hover:underline">
                              {d.hostname}
                            </Link>
                          </td>
                          <td className="px-3 py-3">
                            <DomainStatusBadge status={d.status} />
                          </td>
                          <td className="px-3 py-3">
                            <ScoreText score={d.latest_completed_scan?.score ?? null} complete={d.latest_completed_scan?.score_complete ?? true} />
                          </td>
                          <td className="px-3 py-3 tabular-nums">{open}</td>
                          <td className="px-5 py-3 text-slate-600">{timeAgo(d.latest_completed_scan?.completed_at)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>
        <AddDomainForm />
      </div>
    </>
  );
}
