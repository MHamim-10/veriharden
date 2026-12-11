import Link from "next/link";

import { Logo } from "@/components/logo";
import { ProofSeal, SealGlyph } from "@/components/seal";
import { ButtonLink } from "@/components/ui";

const STEPS = [
  {
    title: "Verify ownership",
    body: "Add a hostname and publish one DNS TXT record. VeriHarden only assesses sites you have proven you control, and checks again before every assessment.",
  },
  {
    title: "Assess the configuration",
    body: "A passive look at HTTPS, TLS versions, the certificate, response headers, cookies and DNS records. No probing and no attack traffic.",
  },
  {
    title: "Fix with clear guidance",
    body: "Each finding explains the risk in plain language, with settings you can adapt for Nginx, Apache, Cloudflare or your DNS provider.",
  },
  {
    title: "Prove the fix",
    body: "Assess again. A finding is resolved only when the new evidence shows the check passing. Share or download the before-and-after report.",
  },
];

const CHECKS = [
  {
    title: "HTTPS and certificate",
    items: ["HTTPS availability", "Certificate chain trust", "Hostname match", "Expiry warnings", "TLS 1.0 and 1.1 switched off"],
  },
  {
    title: "HTTP responses",
    items: [
      "HTTP to HTTPS redirect",
      "Strict-Transport-Security",
      "Content-Security-Policy",
      "Clickjacking protection",
      "X-Content-Type-Options",
      "Referrer-Policy and Permissions-Policy",
      "Cross-Origin-Opener-Policy",
      "No software versions in headers",
      "A published security.txt contact",
    ],
  },
  {
    title: "Cookies",
    items: ["Secure attribute", "HttpOnly on session cookies", "SameSite behaviour", "Cookie values are never stored"],
  },
  {
    title: "DNS and email",
    items: ["Address records", "CAA certificate authority limits", "SPF and DMARC", "DNSSEC status"],
  },
  {
    title: "Malware and blocklists",
    items: [
      "Google Safe Browsing listing",
      "VirusTotal verdicts from 70+ security vendors",
      "URLhaus malware URLs and domain blocklists",
      "Reported separately, never part of the score",
    ],
  },
];

const AFTER = [
  {
    title: "Monitoring",
    body: "Choose daily, weekly or monthly re-assessment. You get an email when a check newly fails or a certificate gets close to expiry, not when nothing changed.",
  },
  {
    title: "Read-only share links",
    body: "Send a client or an auditor one report or one before-and-after proof. The link expires on the date you choose, and you can revoke it at any time.",
  },
  {
    title: "Proof you can hand over",
    body: "Download a PDF of any assessment, or of a comparison that lists exactly which findings were resolved and which are still open.",
  },
  {
    title: "Threat watch",
    body: "Vulnerabilities attackers are exploiting this week, CISA advisories and security headlines, matched to the software your sites reveal.",
  },
];

const AUDIENCE = [
  ["Freelancers and agencies", "Show clients exactly what you fixed, with a report that proves it."],
  ["Small business owners", "Understand your site's security setup without a security background."],
  ["Website administrators", "Catch expiring certificates and configuration drift after changes."],
  ["Junior security professionals", "Evidence-backed findings with the technical detail behind every result."],
];

function EvidenceSlip() {
  return (
    <figure className="relative">
      <div className="rounded-2xl bg-white p-6 ring-1 ring-line sm:p-7">
        <div className="pr-20">
          <p className="text-sm text-slate-500">shop.example.com</p>
          <p className="mt-0.5 font-semibold text-ink">Strict-Transport-Security</p>
        </div>
        <dl className="mt-5 divide-y divide-line border-y border-line text-sm">
          <div className="grid grid-cols-[5.5rem_1fr_auto] items-center gap-3 py-3">
            <dt className="text-slate-500">2 Dec</dt>
            <dd className="font-mono text-[13px] text-slate-500">(header not sent)</dd>
            <dd>
              <span className="rounded-full bg-red-50 px-2 py-0.5 text-xs font-medium text-red-800 ring-1 ring-inset ring-red-300">Fail</span>
            </dd>
          </div>
          <div className="grid grid-cols-[5.5rem_1fr_auto] items-center gap-3 py-3">
            <dt className="text-slate-500">9 Dec</dt>
            <dd className="font-mono text-[13px] text-ink">max-age=31536000</dd>
            <dd>
              <span className="rounded-full bg-emerald-50 px-2 py-0.5 text-xs font-medium text-emerald-800 ring-1 ring-inset ring-emerald-300">
                Pass
              </span>
            </dd>
          </div>
        </dl>
        <p className="mt-4 flex items-start gap-2 text-sm text-slate-700">
          <SealGlyph className="mt-0.5" />
          <span>
            <strong className="font-semibold text-seal-700">Resolved.</strong> The later assessment recorded a pass for the same check, so the fix is
            proven, not assumed.
          </span>
        </p>
      </div>
      <ProofSeal className="absolute -top-10 right-2 h-24 w-24 -rotate-12 sm:-right-8 sm:h-28 sm:w-28" />
      <figcaption className="mt-3 text-sm text-slate-500">How VeriHarden records a fix: the evidence before, the evidence after, and the verdict.</figcaption>
    </figure>
  );
}

export default function LandingPage() {
  return (
    <div className="overflow-x-clip bg-paper">
      <header className="mx-auto flex max-w-6xl items-center justify-between px-4 py-5">
        <Logo />
        <nav className="flex items-center gap-1 sm:gap-2">
          <Link href="/threats" className="hidden whitespace-nowrap rounded-lg px-3 py-2 text-sm font-medium text-ink hover:bg-brand-50 sm:inline-flex">
            Threat watch
          </Link>
          <Link href="/login" className="whitespace-nowrap rounded-lg px-3 py-2 text-sm font-medium text-ink hover:bg-brand-50">
            Sign in
          </Link>
          <ButtonLink href="/register" className="whitespace-nowrap">
            <span className="sm:hidden">Sign up</span>
            <span className="hidden sm:inline">Create free account</span>
          </ButtonLink>
        </nav>
      </header>

      <main>
        <section className="mx-auto grid max-w-6xl items-center gap-14 px-4 pb-20 pt-12 lg:grid-cols-12 lg:pt-20">
          <div className="lg:col-span-7">
            <h1 className="display max-w-[15ch] text-[40px] leading-[1.04] text-ink sm:text-[54px]">
              Fix your site&apos;s security settings, then prove the fix.
            </h1>
            <p className="mt-6 max-w-[56ch] text-lg leading-relaxed text-slate-700">
              VeriHarden checks the HTTPS, headers, cookies and DNS records of sites you own, explains each weakness in plain language, and keeps
              the evidence from before and after every change.
            </p>
            <div className="mt-8 flex flex-wrap gap-3">
              <ButtonLink href="/register" className="px-5 py-2.5 text-base">
                Assess your site
              </ButtonLink>
              <ButtonLink href="#how-it-works" variant="secondary" className="px-5 py-2.5 text-base">
                See how it works
              </ButtonLink>
            </div>
            <p className="mt-5 text-sm text-slate-500">Free to use. Passive checks only, and only on sites you prove you control.</p>
          </div>
          <div className="lg:col-span-5 lg:pl-4">
            <EvidenceSlip />
          </div>
        </section>

        <section id="how-it-works" className="border-t border-line bg-white">
          <div className="mx-auto max-w-6xl px-4 py-20">
            <h2 className="display text-[30px] leading-tight text-ink">From finding to proof in four steps</h2>
            <ol className="relative mt-12 grid gap-10 md:grid-cols-4 md:gap-6">
              <span aria-hidden="true" className="absolute left-4 right-4 top-4 hidden h-px bg-line md:block" />
              {STEPS.map((step, index) => (
                <li key={step.title} className="relative">
                  <span className="relative flex h-8 w-8 items-center justify-center rounded-full bg-ink text-sm font-semibold text-white ring-4 ring-white">
                    {index + 1}
                  </span>
                  <h3 className="mt-5 font-semibold text-ink">{step.title}</h3>
                  <p className="mt-2 text-sm leading-relaxed text-slate-600">{step.body}</p>
                </li>
              ))}
            </ol>
          </div>
        </section>

        <section className="mx-auto grid max-w-6xl gap-12 px-4 py-20 lg:grid-cols-12">
          <div className="lg:col-span-4">
            <h2 className="display text-[30px] leading-tight text-ink">27 checks, each with its evidence</h2>
            <p className="mt-4 leading-relaxed text-slate-700">
              Every result stores what the server actually returned: header values, certificate details, DNS records. Optional hardening is reported as
              a suggestion, never as a vulnerability.
            </p>
            <p className="mt-4 leading-relaxed text-slate-700">
              Each assessment also asks three security services whether they list the site for malware or phishing, so a hacked site is caught early,
              and its delisting can be proven like any other fix.
            </p>
          </div>
          <div className="grid gap-x-10 gap-y-10 sm:grid-cols-2 lg:col-span-8">
            {CHECKS.map((group) => (
              <div key={group.title} className="border-t-2 border-ink pt-4">
                <h3 className="font-semibold text-ink">{group.title}</h3>
                <ul className="mt-3 space-y-2">
                  {group.items.map((item) => (
                    <li key={item} className="flex gap-2.5 text-sm text-slate-700">
                      <svg viewBox="0 0 16 16" className="mt-0.5 h-4 w-4 shrink-0 text-brand-600" aria-hidden="true">
                        <path d="m3.5 8.5 3 3 6-7" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
                      </svg>
                      {item}
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </section>

        <section className="bg-ink text-white">
          <div className="mx-auto max-w-6xl px-4 py-20">
            <h2 className="display max-w-[22ch] text-[30px] leading-tight">After the first fix, it keeps the record straight</h2>
            <div className="mt-10 grid gap-10 md:grid-cols-2 lg:grid-cols-4">
              {AFTER.map((item) => (
                <div key={item.title} className="border-t border-brand-200/40 pt-5">
                  <h3 className="font-semibold text-white">{item.title}</h3>
                  <p className="mt-2 text-sm leading-relaxed text-brand-100/80">{item.body}</p>
                </div>
              ))}
            </div>
          </div>
        </section>

        <section className="mx-auto max-w-6xl px-4 py-20">
          <h2 className="display text-[30px] leading-tight text-ink">Who it helps</h2>
          <dl className="mt-8 grid gap-x-12 gap-y-7 sm:grid-cols-2">
            {AUDIENCE.map(([title, body]) => (
              <div key={title}>
                <dt className="font-semibold text-ink">{title}</dt>
                <dd className="mt-1 text-slate-600">{body}</dd>
              </div>
            ))}
          </dl>
          <div className="mt-14 rounded-2xl bg-white p-7 ring-1 ring-line">
            <h3 className="font-semibold text-ink">What the score means, and what it doesn&apos;t</h3>
            <p className="mt-2 max-w-[80ch] text-sm leading-relaxed text-slate-600">
              The score measures how well one hostname&apos;s configuration matches VeriHarden&apos;s checks at the time of the assessment. It is not a
              measure of overall website security: it does not test application code, plugins, outdated software, or anything behind a login. The
              scoring method is documented and deterministic.
            </p>
          </div>
        </section>
      </main>

      <footer className="border-t border-line">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-6 text-sm text-slate-500">
          <p>VeriHarden is a passive configuration assessment, not a penetration test.</p>
          <a href="https://github.com/MHamim-10/veriharden" className="hover:text-ink" rel="noopener noreferrer">
            Source on GitHub
          </a>
        </div>
      </footer>
    </div>
  );
}
