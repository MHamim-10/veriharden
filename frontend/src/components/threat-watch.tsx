"use client";

// Threat watch: actively exploited vulnerabilities (CISA KEV), CISA
// advisories and security news headlines, plus matches to the user's sites.

import Link from "next/link";
import { useEffect, useState } from "react";

import { api, errorMessage } from "@/lib/api";
import { formatDate, timeAgo } from "@/lib/format";
import type { KevItem, NewsItem, RelevantThreat, ThreatOverview } from "@/lib/types";

import { Alert, Card, CardHeader, EmptyState, Loading, cx } from "./ui";

const nvd = (cve: string) => `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`;

function External({ href, children, className }: { href: string; children: React.ReactNode; className?: string }) {
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" className={cx("hover:underline", className)}>
      {children}
    </a>
  );
}

function RansomwareTag() {
  return <span className="whitespace-nowrap rounded-full bg-red-50 px-2 py-0.5 text-[11px] font-medium text-red-800 ring-1 ring-inset ring-red-200">Used by ransomware</span>;
}

function Relevant({ items }: { items: RelevantThreat[] | null }) {
  if (items === null) return null;
  return (
    <Card>
      <CardHeader
        title="Relevant to your sites"
        description="Software names your sites reveal in their response headers, matched against vulnerabilities CISA has seen exploited. A name in a header does not prove your version is affected."
      />
      {items.length === 0 ? (
        <EmptyState
          title="Nothing to match"
          description="None of your latest assessments revealed a software name we can match. Sites that keep their software names private show nothing here, which is the safer setup."
        />
      ) : (
        <ul className="divide-y divide-line">
          {items.map((item) => (
            <li key={item.product} className="px-5 py-4">
              <p className="font-semibold text-ink">{item.product}</p>
              <ul className="mt-1 space-y-0.5">
                {item.sites.map((site) => (
                  <li key={site.domain_id} className="text-sm text-slate-700">
                    <Link href={`/domains/${site.domain_id}`} className="font-medium text-ink hover:underline">
                      {site.hostname}
                    </Link>{" "}
                    says it runs <code className="rounded bg-slate-100 px-1 py-0.5 font-mono text-[12.5px] text-ink">{site.software}</code>
                  </li>
                ))}
              </ul>
              <p className={cx("mt-2 text-sm", item.kev_count ? "text-red-800" : "text-slate-600")}>
                {item.kev_count
                  ? `CISA lists ${item.kev_count} actively exploited ${item.product} vulnerabilit${item.kev_count === 1 ? "y" : "ies"}${
                      item.ransomware_count ? `, ${item.ransomware_count} used in ransomware campaigns` : ""
                    }. Make sure you run a patched version.`
                  : `No actively exploited ${item.product} vulnerabilities are in CISA's catalogue right now.`}
              </p>
              {item.newest.length > 0 && (
                <ul className="mt-2 space-y-1">
                  {item.newest.map((v) => (
                    <li key={v.cve} className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm">
                      <External href={nvd(v.cve)} className="font-mono text-[12.5px] text-brand-700">
                        {v.cve}
                      </External>
                      <span className="text-slate-700">{v.name}</span>
                      <span className="text-xs text-slate-500">added {formatDate(v.added)}</span>
                      {v.ransomware && <RansomwareTag />}
                    </li>
                  ))}
                </ul>
              )}
              <p className="mt-2 text-xs text-slate-500">
                Hiding the version (see the Software version disclosure check) removes this shortcut for attackers; updating removes the risk.
              </p>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function KevTable({ kev }: { kev: NonNullable<ThreatOverview["kev"]> }) {
  const [all, setAll] = useState(false);
  const rows: KevItem[] = all ? kev.items : kev.items.slice(0, 10);
  return (
    <Card>
      <CardHeader
        title="Actively exploited vulnerabilities"
        description={`The newest additions to CISA's Known Exploited Vulnerabilities catalogue (${kev.total.toLocaleString()} entries): flaws attackers are using right now. Treat any that affect your software as urgent.`}
        action={
          <External href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" className="text-sm font-medium text-brand-700">
            Full catalogue
          </External>
        }
      />
      <div className="hidden grid-cols-[8.5rem_1fr_7.5rem] gap-4 bg-paper px-5 py-2 text-xs font-medium text-slate-500 md:grid" aria-hidden="true">
        <span>Added</span>
        <span>Vulnerability</span>
        <span>Fix by</span>
      </div>
      <ul className="divide-y divide-line text-sm">
        {rows.map((v) => (
          <li key={v.cve} className="grid gap-1 px-5 py-3 md:grid-cols-[8.5rem_1fr_7.5rem] md:gap-4">
            <p className="text-slate-600">
              <span className="md:hidden">Added </span>
              {formatDate(v.added)}
              {v.due && <span className="md:hidden">, fix by {formatDate(v.due)}</span>}
            </p>
            <div className="min-w-0">
              <p className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className="font-medium text-ink">
                  {v.vendor} {v.product}
                </span>
                <External href={nvd(v.cve)} className="font-mono text-[12.5px] text-brand-700">
                  {v.cve}
                </External>
                {v.ransomware && <RansomwareTag />}
              </p>
              <p className="mt-0.5 max-w-2xl text-slate-600 [overflow-wrap:anywhere]">{v.description || v.name}</p>
            </div>
            <p className="hidden text-slate-600 md:block">{v.due ? formatDate(v.due) : "-"}</p>
          </li>
        ))}
      </ul>
      {kev.items.length > 10 && (
        <div className="border-t border-line px-5 py-3">
          <button type="button" onClick={() => setAll((v) => !v)} className="text-sm font-medium text-brand-700 hover:underline">
            {all ? "Show fewer" : `Show all ${kev.items.length} recent additions`}
          </button>
        </div>
      )}
      <p className="border-t border-line px-5 py-3 text-xs text-slate-500">
        Source: CISA Known Exploited Vulnerabilities catalogue, version {kev.catalog_version || "unknown"}. &quot;Fix by&quot; is the deadline for US
        federal agencies.
      </p>
    </Card>
  );
}

function Headlines({ title, home, items, fetchedAt }: { title: string; home: string; items: NewsItem[]; fetchedAt: string | null }) {
  return (
    <Card>
      <CardHeader
        title={title}
        description={fetchedAt ? `Updated ${timeAgo(fetchedAt)}` : "Not loaded yet"}
        action={
          <External href={home} className="text-sm font-medium text-brand-700">
            Visit
          </External>
        }
      />
      {items.length === 0 ? (
        <EmptyState title="No headlines yet" />
      ) : (
        <ul className="divide-y divide-line">
          {items.map((item) => (
            <li key={item.link} className="px-5 py-3">
              <External href={item.link} className="text-sm font-medium text-ink">
                {item.title}
              </External>
              {item.published && <p className="mt-0.5 text-xs text-slate-500">{timeAgo(item.published)}</p>}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

export function ThreatWatch({ signedIn }: { signedIn: boolean }) {
  const [overview, setOverview] = useState<ThreatOverview | null>(null);
  const [relevant, setRelevant] = useState<RelevantThreat[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api<ThreatOverview>("/threats").then(setOverview).catch((err) => setError(errorMessage(err)));
    if (signedIn) api<RelevantThreat[]>("/threats/relevant").then(setRelevant).catch(() => setRelevant([]));
  }, [signedIn]);

  return (
    <>
      <div className="mb-7">
        <h1 className="display text-[28px] leading-tight text-ink">Threat watch</h1>
        <p className="mt-1.5 max-w-[70ch] text-sm text-slate-600">
          Vulnerabilities attackers are exploiting right now, the latest government advisories and security headlines, collected from public sources every
          few hours.{overview?.updated_at && ` Updated ${timeAgo(overview.updated_at)}.`}
        </p>
      </div>
      {error && <Alert tone="error">{error}</Alert>}
      {!overview && !error && <Loading label="Loading threat feeds" />}
      {overview && (
        <div className="space-y-6">
          {signedIn && <Relevant items={relevant} />}
          {overview.kev ? (
            <KevTable kev={overview.kev} />
          ) : (
            <Alert tone="info">The vulnerability catalogue has not been loaded yet. Feeds are refreshed by the scanner every few hours.</Alert>
          )}
          <div className="grid gap-6 md:grid-cols-2 xl:grid-cols-3">
            {overview.advisories && (
              <Headlines title={overview.advisories.name} home={overview.advisories.home} items={overview.advisories.items} fetchedAt={overview.advisories.fetched_at} />
            )}
            {overview.news.map((feed) => (
              <Headlines key={feed.id} title={feed.name} home={feed.home} items={feed.items} fetchedAt={feed.fetched_at} />
            ))}
          </div>
          <p className="text-xs text-slate-500">
            Sources:{" "}
            {overview.sources.map((source, index) => (
              <span key={source.id}>
                {index > 0 && ", "}
                <External href={source.home} className="text-slate-600">
                  {source.name}
                </External>
                {!source.ok && " (not available right now)"}
              </span>
            ))}
            . Headlines link to the original articles; VeriHarden does not copy their text.
          </p>
        </div>
      )}
    </>
  );
}
