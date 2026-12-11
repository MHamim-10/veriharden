# VeriHarden

**Verify. Understand. Harden.**

VeriHarden is a website security configuration assessment and remediation
platform. Website owners verify a hostname through DNS, run a passive
assessment of its HTTPS, certificate, security headers, cookies and DNS
records, get evidence-backed findings with fix instructions, and then reassess
to **prove** each fix with a before-and-after report.

> Status: MVP live at https://veriharden-web.onrender.com (free tier: the first
> visit after a quiet period takes about a minute). See [PROGRESS.md](PROGRESS.md).

## Screenshots

From the live instance, assessing `app.zolcheck.dpdns.org` (a free demo domain).

**Dashboard:** average score, open findings, and findings resolved with evidence
(confirmed by a later assessment).

![Dashboard](docs/screenshots/dashboard.png)

**Remediation proof:** two assessments compared check by check. This one compares
an assessment from 8 December with one run after the release that added four
checks: all four new checks passed, the score held at 100, and only two optional
suggestions remain.

![Remediation proof](docs/screenshots/proof.png)

## What makes it different: the Remediation Proof Engine

- Every check stores what the server actually returned (headers, certificate,
  DNS records), including passing checks.
- A finding is marked **resolved** only when a later assessment records a
  passing result for the same check. A check that could not run never counts as a fix.
- Findings are tracked across assessments (open, resolved, reopened, accepted
  risk), and any two assessments can be compared and exported as a proof PDF.
- **Monitoring:** daily, weekly or monthly re-assessment, with an email when a
  check newly fails, a new finding appears or a finding gets more severe.
- **Read-only share links:** send a client or auditor one report or one
  before-and-after proof. Links expire (1 to 90 days), can be revoked, and only
  a hash of their secret is stored.

## What it checks (24 checks)

| Area | Checks |
| --- | --- |
| HTTPS & certificate | HTTPS availability, chain trust, hostname match, expiry, TLS 1.0/1.1 switched off |
| HTTP responses | HTTP to HTTPS redirect, HSTS, CSP, X-Content-Type-Options, clickjacking protection, Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy, software versions in headers, security.txt |
| Cookies | Secure, HttpOnly, SameSite (names and attributes only, never values) |
| DNS & email | Address records, CAA, SPF, DMARC, DNSSEC |

It is not a vulnerability scanner or penetration test. It sends a few ordinary
requests to hostnames whose owners have proven control: the home page over HTTP
and HTTPS, the standard `/.well-known/security.txt` file, and one TLS 1.0 and one
TLS 1.1 handshake. It never guesses paths, submits forms or scans ports.

## Stack

| Part | Technology |
| --- | --- |
| Frontend | Next.js (App Router), TypeScript, Tailwind CSS |
| Backend | Django 5.2 LTS, Django Ninja, PostgreSQL |
| Scanner | Standalone Python package: standard-library sockets/TLS, dnspython, cryptography |
| Reports | ReportLab |
| Hosting | Render (website + API) + Neon Postgres (free tiers) |

## Run it locally (Windows)

Requirements: Git, Python 3.12, Node.js 20+.

```powershell
cd veriharden
powershell -ExecutionPolicy Bypass -File .\scripts\dev-setup.ps1   # install + run all tests (once)
powershell -ExecutionPolicy Bypass -File .\scripts\dev.ps1         # start API, worker and web app
```

Open http://localhost:3000. Emails (verification and reset links) are printed
in the API window.

macOS/Linux: create a venv, `pip install -e scanner -r backend/requirements-dev.txt`,
then `python manage.py migrate && python manage.py runserver` in `backend/`,
`python manage.py run_worker` in a second terminal, and `npm install && npm run dev`
in `frontend/`.

## Tests

```bash
cd scanner && pytest        # 212 tests: SSRF policy, pinned TLS, redirects, limits, every check
cd backend && pytest        # 89 tests: auth, CSRF, isolation, scan lifecycle, PDFs, share links, monitoring
```

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): components and how a scan runs
- [docs/SECURITY.md](docs/SECURITY.md): threat controls, their tests, and known gaps
- [docs/SCORING.md](docs/SCORING.md): how the score is calculated, and what it does not mean
- [docs/DATABASE.md](docs/DATABASE.md): schema and finding lifecycle
- [docs/API.md](docs/API.md): endpoints
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md): free-tier deployment guide
- [docs/DEMO.md](docs/DEMO.md): demo script and project description
- [docs/decisions/](docs/decisions/): architecture decision records
- [PROJECT_SPEC.md](PROJECT_SPEC.md): scope and acceptance criteria

## License

Copyright (c) 2026 MHamim-10. All rights reserved. No license is granted to
use, copy, modify or distribute this code.
