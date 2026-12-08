import Link from "next/link";

import { Logo } from "@/components/logo";
import { ButtonLink } from "@/components/ui";

const STEPS = [
  {
    title: "Verify ownership",
    body: "Add your hostname and publish a DNS TXT record. VeriHarden only assesses sites you have proven you control.",
  },
  {
    title: "Assess the configuration",
    body: "A passive check of HTTPS, certificate, security headers, cookies and DNS records. No probing, no attack traffic.",
  },
  {
    title: "Fix with clear guidance",
    body: "Every finding explains the risk in plain language, with ready-to-adapt settings for Nginx, Apache and Cloudflare.",
  },
  {
    title: "Prove the fix",
    body: "Reassess, and each finding is marked resolved only when new evidence shows it passing. Download a before-and-after report.",
  },
];

const CHECKS = [
  {
    title: "HTTPS & certificate",
    items: ["HTTPS availability and TLS version", "Certificate trust chain", "Hostname match", "Expiry warnings"],
  },
  {
    title: "Security headers",
    items: ["HTTP to HTTPS redirect", "Strict-Transport-Security", "Content-Security-Policy", "Clickjacking, nosniff, Referrer- and Permissions-Policy"],
  },
  {
    title: "Cookies",
    items: ["Secure attribute", "HttpOnly on session cookies", "SameSite behaviour", "Cookie values are never stored"],
  },
  {
    title: "DNS & email",
    items: ["Address records", "CAA certificate authority limits", "SPF and DMARC", "DNSSEC status"],
  },
];

const AUDIENCE = [
  ["Freelancers and agencies", "Show clients exactly what you fixed, with a report that proves it."],
  ["Small business owners", "Understand your site's security setup without a security background."],
  ["Website administrators", "Catch expiring certificates and configuration drift after changes."],
  ["Junior security professionals", "Evidence-backed findings with the technical detail behind every result."],
];

export default function LandingPage() {
  return (
    <div className="bg-white">
      <header className="mx-auto flex max-w-6xl items-center justify-between px-4 py-5">
        <Logo />
        <nav className="flex items-center gap-2">
          <Link href="/login" className="rounded-md px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-100">
            Sign in
          </Link>
          <ButtonLink href="/register">Create account</ButtonLink>
        </nav>
      </header>

      <section className="mx-auto max-w-6xl px-4 pb-16 pt-12 text-center sm:pt-20">
        <p className="text-sm font-semibold uppercase tracking-widest text-brand-700">Verify. Understand. Harden.</p>
        <h1 className="mx-auto mt-4 max-w-3xl text-4xl font-bold tracking-tight text-slate-900 sm:text-5xl">
          Fix your website&apos;s security configuration, and prove you fixed it.
        </h1>
        <p className="mx-auto mt-5 max-w-2xl text-lg text-slate-600">
          VeriHarden assesses the HTTPS, header, cookie and DNS settings of sites you own, explains each weakness in
          plain language, and records evidence before and after every fix.
        </p>
        <div className="mt-8 flex flex-wrap justify-center gap-3">
          <ButtonLink href="/register" className="px-5 py-2.5 text-base">
            Assess your site
          </ButtonLink>
          <ButtonLink href="#how-it-works" variant="secondary" className="px-5 py-2.5 text-base">
            How it works
          </ButtonLink>
        </div>
      </section>

      <section id="how-it-works" className="border-t border-slate-200 bg-slate-50 py-16">
        <div className="mx-auto max-w-6xl px-4">
          <h2 className="text-2xl font-semibold tracking-tight text-slate-900">How it works</h2>
          <ol className="mt-8 grid gap-6 sm:grid-cols-2 lg:grid-cols-4">
            {STEPS.map((step, index) => (
              <li key={step.title} className="rounded-lg bg-white p-5 shadow-sm ring-1 ring-slate-200">
                <span className="flex h-8 w-8 items-center justify-center rounded-full bg-brand-700 text-sm font-semibold text-white">
                  {index + 1}
                </span>
                <h3 className="mt-4 font-semibold text-slate-900">{step.title}</h3>
                <p className="mt-2 text-sm text-slate-600">{step.body}</p>
              </li>
            ))}
          </ol>
        </div>
      </section>

      <section className="py-16">
        <div className="mx-auto max-w-6xl px-4">
          <h2 className="text-2xl font-semibold tracking-tight text-slate-900">What VeriHarden checks</h2>
          <p className="mt-2 max-w-2xl text-slate-600">
            Twenty checks across four areas, each with stored evidence. Missing optional hardening is reported as a
            suggestion, never as a vulnerability.
          </p>
          <div className="mt-8 grid gap-6 sm:grid-cols-2 lg:grid-cols-4">
            {CHECKS.map((group) => (
              <div key={group.title} className="rounded-lg p-5 ring-1 ring-slate-200">
                <h3 className="font-semibold text-slate-900">{group.title}</h3>
                <ul className="mt-3 space-y-2 text-sm text-slate-600">
                  {group.items.map((item) => (
                    <li key={item} className="flex gap-2">
                      <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-brand-600" aria-hidden="true" />
                      {item}
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </div>
      </section>

      <section className="border-y border-slate-200 bg-brand-900 py-16 text-white">
        <div className="mx-auto grid max-w-6xl gap-10 px-4 lg:grid-cols-2">
          <div>
            <h2 className="text-2xl font-semibold tracking-tight">Why remediation proof matters</h2>
            <p className="mt-4 text-brand-100">
              A list of problems is only half the job. When you or your developer change a setting, you need to know it
              worked, and often you need to show someone else.
            </p>
          </div>
          <ul className="space-y-4 text-sm text-brand-50">
            <li>
              <strong className="text-white">Evidence, not checkmarks.</strong> Every result stores what the server
              actually returned: headers, certificate details, DNS records.
            </li>
            <li>
              <strong className="text-white">Resolved means verified.</strong> A finding is only resolved when a later
              assessment records a passing result. A check that could not run never counts as a fix.
            </li>
            <li>
              <strong className="text-white">Reports you can hand over.</strong> Download a PDF for any assessment,
              or a before-and-after proof report comparing two.
            </li>
          </ul>
        </div>
      </section>

      <section className="py-16">
        <div className="mx-auto max-w-6xl px-4">
          <h2 className="text-2xl font-semibold tracking-tight text-slate-900">Who it helps</h2>
          <div className="mt-8 grid gap-6 sm:grid-cols-2">
            {AUDIENCE.map(([title, body]) => (
              <div key={title}>
                <h3 className="font-semibold text-slate-900">{title}</h3>
                <p className="mt-1 text-sm text-slate-600">{body}</p>
              </div>
            ))}
          </div>
          <div className="mt-12 rounded-lg bg-slate-50 p-6 ring-1 ring-slate-200">
            <h3 className="font-semibold text-slate-900">What the score means, and what it doesn&apos;t</h3>
            <p className="mt-2 text-sm text-slate-600">
              The score measures how well one hostname&apos;s configuration matches VeriHarden&apos;s checks at the time
              of the assessment. It is not a measure of overall website security: it does not test application code,
              plugins, outdated software, or anything behind a login. The scoring method is documented and
              deterministic.
            </p>
          </div>
        </div>
      </section>

      <footer className="border-t border-slate-200 py-8">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 text-sm text-slate-500">
          <p>VeriHarden is a passive configuration assessment, not a penetration test.</p>
          <a href="https://github.com/MHamim-10/veriharden" className="hover:text-slate-800" rel="noopener noreferrer">
            Source on GitHub
          </a>
        </div>
      </footer>
    </div>
  );
}
