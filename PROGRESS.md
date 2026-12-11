# Progress

## Current checkpoint

**Release 3 built and tested locally (2026-12-11); waiting for push and API keys.**
Release 2 is live and verified (below).

## Release 3 (2026-12-11): malware reputation lookups and Threat watch

Verified with real output on a Linux VM (Python 3.12.16, Node 22, Postgres 16.2):

- Scanner (engine 0.3.0, ruleset 2026.12.3): **231 tests passing** (19 new for
  the reputation checks: verdicts for each service, missing keys, rejected keys,
  rate limits, unreachable services, keys never in results, out-of-time lookups,
  non-HTTPS refused, response size cap, never scored). Ruff clean.
- Backend: **104 tests passing on SQLite and on PostgreSQL 16.2** (15 new: keys
  passed to the scanner, a listing tracked as a finding, the PDF still renders; RSS
  and Atom parsing, hostile XML refused, KEV parsing, fallback URLs, failed
  refreshes keep old items, the public overview, per-user relevance with
  whole-word matching so PHP does not match PHPMailer). `makemigrations --check`:
  no changes.
- Frontend: `tsc --noEmit` and `next build` pass. Browser test against the full
  local stack: all 18 checks pass (the Release 2 flow plus the reputation panel,
  the public Threat watch page, the 10-row list expanding to 30, `rel=noopener`
  on external links, and the signed-in relevance section); no CSP violations.
  Layout checked at 1440 px and 390 px.
- Real data in the VM: the KEV feed loaded (1,825 entries, catalogue 2026.12.10).
  The VM's network allowlist blocks cisa.gov and the news sites, so those feeds
  are first tested in production.
- Not yet observed: real answers from Safe Browsing, VirusTotal and URLhaus
  (they need the owner's free keys on Render).

See ADR-0005 for the decisions.

## Release 2 in production (2026-12-11)

Production checks after the push (2026-12-11): the new migrations ran on Neon;
a new assessment of `app.zolcheck.dpdns.org` used engine 0.2.0 / ruleset
2026.12.2 and passed all four new checks (score 100; CAA and DNSSEC remain as
informational suggestions); a comparison share link opened without an account
and exposed no email address; the "Wake the scan worker" workflow ran
successfully (manual run). Not yet observed: a scheduled assessment and an
alert email.

## Release 2 (2026-12-10): share links, monitoring, 4 new checks, new design

Verified with real output on a Linux VM (Python 3.12.16, Node 22, Postgres 16.2):

- Scanner: **212 tests passing** (28 new: legacy TLS against real TLS 1.0/1.1
  and modern local servers, version disclosure, COOP, security.txt parsing,
  capped and chunked body reading, policy re-check before the TLS probe). Ruff clean.
- Backend: **89 tests passing on SQLite and on PostgreSQL 16.2** (19 new: share
  links incl. hashing, public payload privacy, expiry/revocation/deleted-domain
  404s and isolation; monitoring incl. scheduling, quotas, alerts, failure
  de-duplication and lapsed ownership). `makemigrations --check`: no changes.
- Frontend: `tsc --noEmit` and `next build` pass. Browser test (headless Chrome)
  against the full local stack passed: sign in, create a share link from the UI,
  open it in a separate no-account session, download its PDF, change monitoring
  and reload, revoke and see the link stop working; no CSP violations.
- Production confirmed on 2026-12-11 (see the checkpoint above).

See ADR-0004 for the decisions.

## Production (2026-12-08)

- Website https://veriharden-web.onrender.com and API on Render free (Frankfurt),
  database on Neon free. CI green on GitHub (tests, Postgres, build, secret scan).
- Vercel account was held for verification, so the website moved to Render (ADR-0003).
- Smoke test by the owner, all passed: register, email confirmation (link from
  API logs; Brevo not configured), sign in, add `app.zolcheck.dpdns.org`
  (free DigitalPlat domain, DNS on Cloudflare), DNS TXT verification, assessment
  **99/100** (1 low: CSP `'unsafe-inline'`; info: CAA, DMARC, DNSSEC, SPF;
  12 passed), PDF report. After publishing SPF and DMARC, a second assessment
  and the Remediation Proof Report showed **2 resolved, 0 regressed**.

## Verified (with real test output)

- Scanner package: **184 tests passing** (Python 3.13, cloud workspace) —
  hostname validation, IP policy (SSRF), pinned HTTP client against local
  servers (redirect rules, slow-header timeout, header size caps, 103 Early
  Hints), real TLS handshakes (valid, expired, hostname mismatch, self-signed,
  unknown CA, plain HTTP on 443), all check logic, scoring, remediation coverage,
  end-to-end engine runs including private-address refusal. Lint clean (ruff).
- Backend pure logic: **30 tests passing** — finding lifecycle, scan comparison,
  TXT verification values, PDF rendering with hostile input.
- Frontend: strict TypeScript check of all application code (against stand-in
  React/Next types; real types are checked by `next build`).

## Verified on the owner's Windows machine (scripts/dev-setup.ps1, 2026-12-08)

- Python 3.12.10, Django 5.2.20, Next.js 16.5.1.
- Lint (ruff): clean. Django system check: clean. Migrations generated and applied.
- Backend: **70 tests passing** (auth, CSRF, rate limits, domain verification,
  cross-user isolation on 12 endpoints, scan lifecycle with resolution proof,
  PDFs, dashboard, plus the 30 pure-logic tests).
- Frontend: production build and type check passing.
- Scanner: 183/184 on first run. The failure revealed a real Windows difference
  (a non-TLS server on port 443 shows up as a connection reset, not an SSL
  error); fixed in `net/tls.py` so it is reported as a failed handshake.

## Done earlier

- 2026-12-07 — Phase 0 architecture review; decisions D1–D11 (ADR-0001).
- 2026-12-07 — Dev machine: Git 2.56.1, Node 26.14.0, npm 11.21.3, Python 3.12.10.
- 2026-12-07 — Repository created with initial docs.

## Next

Nothing required. Possible later work: a custom domain (better email
delivery, HSTS includeSubDomains), dependency audit follow-ups, more checks.

## Improvements done after launch (2026-12-08)

- Nonce-based CSP (`frontend/src/proxy.ts`): the website's own assessment went
  from 99 to **100/100** (CSP finding resolved).
- Real email through Brevo (restricted API key); password-reset email received.
- `TRUSTED_PROXY_COUNT` set to 6 from a measured `X-Forwarded-For` count (ADR-0003).

## Decisions log

- ADR-0001: stack, hosting, core design (Phase 0).
- ADR-0003: website hosted on Render instead of Vercel.
- ADR-0002: implementation choices (standard-library HTTP client for the
  scanner, SQLite for local dev, migrations at container start, and others).
- ADR-0004: share links, monitoring, four new checks, visual design.
- ADR-0005: malware reputation lookups and Threat watch.
